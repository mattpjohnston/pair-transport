//! Single connection supervisor state machine.
//!
//! Pure deterministic state machine implementing:
//! - Last-working-route-first reconnection
//! - Probe-before-reconnect on wake / network change
//! - Make-before-break route upgrades (e.g. `Relay` -> `DirectUdp` / `LanDirect` / `Tailscale`)
//! - `always_on: false` laptop sleep / idle awareness
//! - `(seq, event_log_id)` cursor tracking across disconnects and log rotations

use serde::{Deserialize, Serialize};

/// Transport route classes ordered by native preference (lower rank is preferred).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    /// Local Unix socket / Named Pipe on the same machine.
    UnixSocket,
    /// Direct Tailscale Serve / Tailnet HTTPS or `WireGuard` path (`$0` relay egress).
    Tailscale,
    /// Local network direct path (mDNS / LAN UDP).
    LanDirect,
    /// Direct WAN UDP hole-punched path.
    DirectUdp,
    /// Relayed `wss://` path through `pair-relay`.
    Relay,
}

impl RouteKind {
    /// Returns true if `self` is strictly preferable to `other` for make-before-break upgrades.
    pub const fn is_better_than(self, other: Self) -> bool {
        (self as u8) < (other as u8)
    }
}

/// Resumable stream cursor tracking contiguous event sequence numbers per event log epoch.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StreamCursor {
    /// Highest contiguously observed sequence number.
    pub seq: u64,
    /// Identifier of the remote event log instance (changes on host log rotation/reset).
    pub event_log_id: String,
}

/// Configuration for [`ConnectionSupervisor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorConfig {
    /// Laptop-aware default is `false`: stay idle while suspended or when no consumer is active.
    pub always_on: bool,
    /// Candidate routes enabled for this peer.
    pub candidate_routes: Vec<RouteKind>,
    /// Minimum milliseconds between background upgrade probes while on a suboptimal route.
    pub upgrade_probe_interval_ms: u64,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            always_on: false,
            candidate_routes: vec![
                RouteKind::Tailscale,
                RouteKind::LanDirect,
                RouteKind::DirectUdp,
                RouteKind::Relay,
            ],
            upgrade_probe_interval_ms: 15_000,
        }
    }
}

/// Observable state of [`ConnectionSupervisor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorState {
    /// Idle (zero outbound connections).
    Idle,
    /// Probing ordered candidate routes before opening or switching a session.
    Probing,
    /// Connected on `active`, optionally establishing a higher-priority `standby` route.
    Connected {
        active: RouteKind,
        standby: Option<RouteKind>,
    },
    /// Lost connectivity and awaiting probe results before reconnecting.
    Reconnecting,
    /// Host OS is suspended (laptop lid closed / sleep); suppresses reconnect storms.
    Suspended,
}

/// Input events fed into [`ConnectionSupervisor::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorEvent {
    /// Consumer requests an active connection (or startup with `always_on: true`).
    Start,
    /// All local consumers detached; return to idle if `always_on == false`.
    Stop,
    /// OS `netwatch` reported an interface or routing table change.
    NetworkChanged { now_ms: u64 },
    /// OS entered sleep / suspend.
    SystemSuspend,
    /// OS woke from sleep / suspend.
    SystemWake { now_ms: u64 },
    /// Result of probing a candidate route.
    ProbeResult { route: RouteKind, reachable: bool },
    /// Primary transport connection established on `route`.
    Connected { route: RouteKind, now_ms: u64 },
    /// Primary transport dropped unexpectedly.
    ConnectionLost { now_ms: u64 },
    /// Make-before-break standby connection succeeded and is ready for seamless cutover.
    StandbyReady { route: RouteKind },
    /// Make-before-break standby attempt failed; keep `active` intact.
    StandbyFailed { route: RouteKind },
    /// Monotonic clock tick for periodic route-upgrade probing.
    Tick { now_ms: u64 },
    /// Stream event received, advancing or resetting the `(seq, event_log_id)` cursor.
    FrameReceived { seq: u64, event_log_id: String },
}

/// Side-effect actions returned by [`ConnectionSupervisor::step`] for the runtime to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorAction {
    /// Probe candidate routes in the exact returned priority order (last-working-route first).
    ProbeRoutes(Vec<RouteKind>),
    /// Connect primary session on `route`, resuming from `cursor` if non-empty.
    Connect {
        route: RouteKind,
        cursor: StreamCursor,
    },
    /// Open a parallel standby connection on a better route without closing the active route.
    EstablishStandby {
        route: RouteKind,
        cursor: StreamCursor,
    },
    /// Cut over traffic from `from` to `to` (make-before-break complete) and close `from`.
    PromoteStandby { from: RouteKind, to: RouteKind },
    /// Close active/standby connections cleanly.
    Disconnect,
    /// Remote `event_log_id` rotated; consumer should resync from sequence `0` of new log.
    CursorLogRotated {
        previous_event_log_id: String,
        new_event_log_id: String,
    },
}

/// Single connection supervisor state machine.
#[derive(Debug, Clone)]
pub struct ConnectionSupervisor {
    config: SupervisorConfig,
    state: SupervisorState,
    consumer_active: bool,
    last_working_route: Option<RouteKind>,
    cursor: StreamCursor,
    last_upgrade_probe_ms: Option<u64>,
}

impl ConnectionSupervisor {
    /// Creates a new supervisor initialized in [`SupervisorState::Idle`].
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            config,
            state: SupervisorState::Idle,
            consumer_active: false,
            last_working_route: None,
            cursor: StreamCursor::default(),
            last_upgrade_probe_ms: None,
        }
    }

    /// Returns the current supervisor state.
    pub const fn state(&self) -> SupervisorState {
        self.state
    }

    /// Returns the last route that successfully carried a connection.
    pub const fn last_working_route(&self) -> Option<RouteKind> {
        self.last_working_route
    }

    /// Returns the current `(seq, event_log_id)` stream cursor.
    pub fn cursor(&self) -> &StreamCursor {
        &self.cursor
    }

    /// Orders candidate routes putting `last_working_route` first, followed by remaining routes
    /// in native preference order.
    pub fn ordered_probe_routes(&self) -> Vec<RouteKind> {
        let mut ordered = Vec::with_capacity(self.config.candidate_routes.len());
        if let Some(last) = self.last_working_route
            && self.config.candidate_routes.contains(&last)
        {
            ordered.push(last);
        }
        let mut rest: Vec<RouteKind> = self
            .config
            .candidate_routes
            .iter()
            .copied()
            .filter(|r| !ordered.contains(r))
            .collect();
        rest.sort();
        rest.dedup();
        ordered.extend(rest);
        ordered
    }

    /// Returns strictly better candidate routes than `active`, ordered best-first.
    fn better_routes_than(&self, active: RouteKind) -> Vec<RouteKind> {
        let mut better: Vec<RouteKind> = self
            .config
            .candidate_routes
            .iter()
            .copied()
            .filter(|r| r.is_better_than(active))
            .collect();
        better.sort();
        better.dedup();
        better
    }

    /// Processes a single [`SupervisorEvent`] and returns the exact runtime actions to perform.
    pub fn step(&mut self, event: SupervisorEvent) -> Vec<SupervisorAction> {
        match event {
            SupervisorEvent::Start => self.handle_start(),
            SupervisorEvent::Stop => self.handle_stop(),
            SupervisorEvent::SystemSuspend => self.handle_suspend(),
            SupervisorEvent::SystemWake { now_ms } => self.handle_wake(now_ms),
            SupervisorEvent::NetworkChanged { now_ms } => self.handle_network_changed(now_ms),
            SupervisorEvent::ProbeResult { route, reachable } => {
                self.handle_probe_result(route, reachable)
            }
            SupervisorEvent::Connected { route, now_ms } => self.handle_connected(route, now_ms),
            SupervisorEvent::ConnectionLost { now_ms } => self.handle_connection_lost(now_ms),
            SupervisorEvent::StandbyReady { route } => self.handle_standby_ready(route),
            SupervisorEvent::StandbyFailed { route } => self.handle_standby_failed(route),
            SupervisorEvent::Tick { now_ms } => self.handle_tick(now_ms),
            SupervisorEvent::FrameReceived { seq, event_log_id } => {
                self.handle_frame_received(seq, event_log_id)
            }
        }
    }

    fn wants_connection(&self) -> bool {
        self.consumer_active || self.config.always_on
    }

    fn handle_start(&mut self) -> Vec<SupervisorAction> {
        self.consumer_active = true;
        match self.state {
            SupervisorState::Idle => {
                let routes = self.ordered_probe_routes();
                if routes.is_empty() {
                    return Vec::new();
                }
                self.state = SupervisorState::Probing;
                vec![SupervisorAction::ProbeRoutes(routes)]
            }
            SupervisorState::Probing
            | SupervisorState::Connected { .. }
            | SupervisorState::Reconnecting
            | SupervisorState::Suspended => Vec::new(),
        }
    }

    fn handle_stop(&mut self) -> Vec<SupervisorAction> {
        self.consumer_active = false;
        if self.config.always_on {
            return Vec::new();
        }
        if self.state == SupervisorState::Idle {
            return Vec::new();
        }
        self.state = SupervisorState::Idle;
        vec![SupervisorAction::Disconnect]
    }

    fn handle_suspend(&mut self) -> Vec<SupervisorAction> {
        let was_active = matches!(
            self.state,
            SupervisorState::Connected { .. }
                | SupervisorState::Probing
                | SupervisorState::Reconnecting
        );
        self.state = SupervisorState::Suspended;
        if was_active {
            vec![SupervisorAction::Disconnect]
        } else {
            Vec::new()
        }
    }

    fn handle_wake(&mut self, now_ms: u64) -> Vec<SupervisorAction> {
        if self.state != SupervisorState::Suspended {
            return Vec::new();
        }
        if !self.wants_connection() {
            self.state = SupervisorState::Idle;
            return Vec::new();
        }
        self.last_upgrade_probe_ms = Some(now_ms);
        let routes = self.ordered_probe_routes();
        if routes.is_empty() {
            self.state = SupervisorState::Idle;
            return Vec::new();
        }
        self.state = SupervisorState::Probing;
        // Probe-before-reconnect: probe last working route first before dialing.
        vec![SupervisorAction::ProbeRoutes(routes)]
    }

    fn handle_network_changed(&mut self, now_ms: u64) -> Vec<SupervisorAction> {
        match self.state {
            SupervisorState::Idle | SupervisorState::Suspended => Vec::new(),
            SupervisorState::Connected { active, .. } => {
                // Probe better routes first (or verify current path) before breaking active conn.
                self.last_upgrade_probe_ms = Some(now_ms);
                let mut routes = self.better_routes_than(active);
                if !routes.contains(&active) {
                    routes.push(active);
                }
                vec![SupervisorAction::ProbeRoutes(routes)]
            }
            SupervisorState::Probing | SupervisorState::Reconnecting => {
                let routes = self.ordered_probe_routes();
                if routes.is_empty() {
                    Vec::new()
                } else {
                    self.state = SupervisorState::Probing;
                    vec![SupervisorAction::ProbeRoutes(routes)]
                }
            }
        }
    }

    fn handle_probe_result(&mut self, route: RouteKind, reachable: bool) -> Vec<SupervisorAction> {
        if !reachable {
            return Vec::new();
        }
        match self.state {
            SupervisorState::Probing | SupervisorState::Reconnecting => {
                vec![SupervisorAction::Connect {
                    route,
                    cursor: self.cursor.clone(),
                }]
            }
            SupervisorState::Connected { active, standby } => {
                if route.is_better_than(active) && standby.is_none() {
                    self.state = SupervisorState::Connected {
                        active,
                        standby: Some(route),
                    };
                    vec![SupervisorAction::EstablishStandby {
                        route,
                        cursor: self.cursor.clone(),
                    }]
                } else {
                    Vec::new()
                }
            }
            SupervisorState::Idle | SupervisorState::Suspended => Vec::new(),
        }
    }

    fn handle_connected(&mut self, route: RouteKind, now_ms: u64) -> Vec<SupervisorAction> {
        if self.state == SupervisorState::Suspended || !self.wants_connection() {
            return vec![SupervisorAction::Disconnect];
        }
        self.last_working_route = Some(route);
        self.last_upgrade_probe_ms = Some(now_ms);
        self.state = SupervisorState::Connected {
            active: route,
            standby: None,
        };
        Vec::new()
    }

    fn handle_connection_lost(&mut self, _now_ms: u64) -> Vec<SupervisorAction> {
        if self.state == SupervisorState::Suspended || !self.wants_connection() {
            if !self.wants_connection() {
                self.state = SupervisorState::Idle;
            }
            return Vec::new();
        }
        self.state = SupervisorState::Reconnecting;
        let routes = self.ordered_probe_routes();
        if routes.is_empty() {
            Vec::new()
        } else {
            vec![SupervisorAction::ProbeRoutes(routes)]
        }
    }

    fn handle_standby_ready(&mut self, route: RouteKind) -> Vec<SupervisorAction> {
        if let SupervisorState::Connected { active, standby } = self.state
            && standby == Some(route)
        {
            self.last_working_route = Some(route);
            self.state = SupervisorState::Connected {
                active: route,
                standby: None,
            };
            return vec![SupervisorAction::PromoteStandby {
                from: active,
                to: route,
            }];
        }
        Vec::new()
    }

    fn handle_standby_failed(&mut self, route: RouteKind) -> Vec<SupervisorAction> {
        if let SupervisorState::Connected { active, standby } = self.state
            && standby == Some(route)
        {
            // Keep active route untouched on standby failure.
            self.state = SupervisorState::Connected {
                active,
                standby: None,
            };
        }
        Vec::new()
    }

    fn handle_tick(&mut self, now_ms: u64) -> Vec<SupervisorAction> {
        if let SupervisorState::Connected {
            active,
            standby: None,
        } = self.state
        {
            let better = self.better_routes_than(active);
            if better.is_empty() {
                return Vec::new();
            }
            let due = self.last_upgrade_probe_ms.is_none_or(|prev| {
                now_ms.saturating_sub(prev) >= self.config.upgrade_probe_interval_ms
            });
            if due {
                self.last_upgrade_probe_ms = Some(now_ms);
                return vec![SupervisorAction::ProbeRoutes(better)];
            }
        }
        Vec::new()
    }

    fn handle_frame_received(&mut self, seq: u64, event_log_id: String) -> Vec<SupervisorAction> {
        if self.cursor.event_log_id.is_empty() {
            self.cursor.event_log_id = event_log_id;
            self.cursor.seq = seq;
            return Vec::new();
        }
        if self.cursor.event_log_id != event_log_id {
            let previous_event_log_id =
                std::mem::replace(&mut self.cursor.event_log_id, event_log_id.clone());
            self.cursor.seq = seq;
            return vec![SupervisorAction::CursorLogRotated {
                previous_event_log_id,
                new_event_log_id: event_log_id,
            }];
        }
        if seq > self.cursor.seq {
            self.cursor.seq = seq;
        }
        Vec::new()
    }
}
