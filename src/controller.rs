//! Zero-config dual-signal bottleneck-capture state machine (V2.5, stale-cap & tail guards).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkMode {
    Free,
    Locked,
}

impl LinkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkMode::Free => "FREE",
            LinkMode::Locked => "LOCKED",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DirectionInput {
    pub rate_mbps: f64,
    pub peer_rate_mbps: f64,
    pub delay_delta_ms: Option<f64>,
    pub has_local_qdisc: bool,
    pub local_backlog_bytes: u32,
    pub local_drops_delta: u32,
}

/// Resolves directional queuing delay deltas without cross-contaminating UL/DL
/// during transient OWD misses or strongly asymmetric RTT-only traffic.
pub fn resolve_direction_delays(
    dl_owd_delta_ms: Option<f64>,
    ul_owd_delta_ms: Option<f64>,
    rtt_delta_ms: Option<f64>,
    rx_mbps: f64,
    tx_mbps: f64,
    has_owd_capable: bool,
    owd_silent_ticks: u32,
    owd_fallback_after_ticks: u32,
) -> (Option<f64>, Option<f64>) {
    if dl_owd_delta_ms.is_some() || ul_owd_delta_ms.is_some() {
        return (dl_owd_delta_ms, ul_owd_delta_ms);
    }
    // Wait out transient drops/timeouts on a confirmed OWD reflector rather than
    // feeding bidirectional RTT bloat into the wrong direction.
    if has_owd_capable && owd_silent_ticks < owd_fallback_after_ticks {
        return (None, None);
    }
    let dl = if tx_mbps >= 5.0 && tx_mbps >= rx_mbps * 4.0 {
        None
    } else {
        rtt_delta_ms
    };
    let ul = if rx_mbps >= 5.0 && rx_mbps >= tx_mbps * 4.0 {
        None
    } else {
        rtt_delta_ms
    };
    (dl, ul)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DirectionDecision {
    pub mode: LinkMode,
    pub cap_mbps: Option<f64>,
    pub smooth_mbps: f64,
    pub peak_mbps: f64,
    pub last_cap_mbps: Option<f64>,
    pub reason: &'static str,
}

#[derive(Debug, Clone)]
pub struct ShadowController {
    mode: LinkMode,
    cap_mbps: Option<f64>,
    last_cap_mbps: Option<f64>,
    bloat_ceiling_mbps: Option<f64>,
    peak_mbps: f64,
    active_buf: [f64; 4],
    active_len: usize,
    active_idx: usize,
    smooth_mbps: f64,
    cooldown: u32,
    capture_streak: u32,
    clean_sat_streak: u32,
    local_hold_streak: u32,
    idle_ticks: u32,
    relax_counter: u32,
    cong_delta_ms: f64,
    clear_delta_ms: f64,
    load_floor_mbps: f64,
    capture_factor: f64,
    cut_factor: f64,
    ramp_factor: f64,
    min_cap_mbps: f64,
    cooldown_ticks: u32,
    idle_relax_ticks: u32,
    relax_step_ticks: u32,
    relax_factor: f64,
    history_reset_ticks: u32,
}

impl Default for ShadowController {
    fn default() -> Self {
        Self {
            mode: LinkMode::Free,
            cap_mbps: None,
            last_cap_mbps: None,
            bloat_ceiling_mbps: None,
            peak_mbps: 0.0,
            active_buf: [0.0; 4],
            active_len: 0,
            active_idx: 0,
            smooth_mbps: 0.0,
            cooldown: 0,
            capture_streak: 0,
            clean_sat_streak: 0,
            local_hold_streak: 0,
            idle_ticks: 0,
            relax_counter: 0,
            cong_delta_ms: 15.0,
            clear_delta_ms: 8.0,
            load_floor_mbps: 2.0,
            capture_factor: 0.88,
            cut_factor: 0.90,
            ramp_factor: 1.04,
            min_cap_mbps: 2.0,
            cooldown_ticks: 4,
            // Hold learned cap longer across bursty/video-segment traffic.
            idle_relax_ticks: 120,
            relax_step_ticks: 4,
            relax_factor: 1.01,
            history_reset_ticks: 40,
        }
    }
}

impl ShadowController {
    pub fn with_min_cap(min_cap_mbps: f64) -> Self {
        Self {
            min_cap_mbps: min_cap_mbps.max(1.0),
            ..Self::default()
        }
    }

    fn record_active_rate(&mut self, rate_mbps: f64) -> f64 {
        self.active_buf[self.active_idx] = rate_mbps;
        self.active_idx = (self.active_idx + 1) % self.active_buf.len();
        if self.active_len < self.active_buf.len() {
            self.active_len += 1;
        }
        let sum: f64 = self.active_buf[..self.active_len].iter().sum();
        self.smooth_mbps = sum / self.active_len as f64;
        self.smooth_mbps
    }

    fn reset_active_window(&mut self) {
        self.active_buf = [0.0; 4];
        self.active_len = 0;
        self.active_idx = 0;
        self.smooth_mbps = 0.0;
    }

    pub fn step(&mut self, inp: DirectionInput) -> DirectionDecision {
        if inp.rate_mbps > self.peak_mbps {
            self.peak_mbps = inp.rate_mbps;
        }
        if self.cooldown > 0 {
            self.cooldown -= 1;
        }

        let delta = inp.delay_delta_ms;
        let congested = delta.is_some_and(|d| d >= self.cong_delta_ms);
        let calm = delta.is_some_and(|d| d <= self.clear_delta_ms);
        let local_busy = inp.has_local_qdisc && (inp.local_backlog_bytes > 4096 || inp.local_drops_delta > 0);
        // Ignore pure TCP ACK return traffic (up to ~4.5% of peer direction rate).
        let effective_floor = self.load_floor_mbps.max(inp.peer_rate_mbps * 0.045);
        let active = inp.rate_mbps >= effective_floor;

        if !active {
            self.capture_streak = 0;
            self.clean_sat_streak = 0;
            self.local_hold_streak = 0;
            self.idle_ticks = self.idle_ticks.saturating_add(1);
            if self.idle_ticks >= self.history_reset_ticks {
                self.reset_active_window();
            }
            let reason = if self.mode == LinkMode::Locked && self.idle_ticks >= self.idle_relax_ticks {
                self.relax_counter = self.relax_counter.saturating_add(1);
                if self.relax_counter < self.relax_step_ticks {
                    "idle_hold"
                } else {
                    self.relax_counter = 0;
                    if let Some(cap) = self.cap_mbps {
                        let target = (self.peak_mbps * 1.1).max(cap);
                        let next = cap * self.relax_factor;
                        if next >= target {
                            self.mode = LinkMode::Free;
                            self.cap_mbps = None;
                            // Clear stale caps so an old low capture cannot poison a fresh download.
                            self.last_cap_mbps = None;
                            self.bloat_ceiling_mbps = None;
                            "relax_to_free"
                        } else {
                            self.cap_mbps = Some(next);
                            "relax_idle"
                        }
                    } else {
                        self.mode = LinkMode::Free;
                        "idle"
                    }
                }
            } else {
                self.relax_counter = 0;
                "idle"
            };
            return self.decision(reason);
        }

        let smooth = self.record_active_rate(inp.rate_mbps);
        self.idle_ticks = 0;
        self.relax_counter = 0;

        if congested {
            self.clean_sat_streak = 0;
            if local_busy {
                self.capture_streak = 0;
                // Sparse ICMP probes bypass elephant flows in fq_codel (~0-5 ms),
                // so sustained large delay deltas (>= 20 ms for >= 4 ticks) indicate
                // upstream ISP bloat even while the local qdisc is busy (dual-queue deadlock).
                let severe_bloat = delta.is_some_and(|d| d >= 20.0);
                if severe_bloat {
                    self.local_hold_streak = self.local_hold_streak.saturating_add(1);
                } else {
                    self.local_hold_streak = 0;
                }
                if self.local_hold_streak < 4 {
                    return self.decision("hold_local_queue");
                }
                self.local_hold_streak = 0;
            } else {
                self.local_hold_streak = 0;
            }
            if self.cooldown > 0 {
                return self.decision("cooldown");
            }
            // Use the lower of current instant rate and 4-sample active mean to
            // avoid locking onto a single ISP token-bucket start burst.
            let basis = smooth.min(inp.rate_mbps);
            let reason = match self.mode {
                LinkMode::Free => {
                    // Ignore draining-tail ticks where instantaneous rate drops sharply
                    // below the recent active mean (e.g. download finishing while ISP queue drains).
                    if self.active_len >= 2 && inp.rate_mbps < smooth * 0.4 {
                        self.capture_streak = 0;
                        return self.decision("free_draining");
                    }
                    // Require 3 consecutive congested ticks (~0.75 s) before entering
                    // LOCKED so single-tick web bursts or ICMP jitter do not throttle
                    // an otherwise healthy line during light daily browsing.
                    self.capture_streak = self.capture_streak.saturating_add(1);
                    if self.capture_streak < 3 {
                        return self.decision("free_confirm");
                    }
                    self.capture_streak = 0;
                    let mut captured = (basis * self.capture_factor).max(self.min_cap_mbps);
                    if let Some(prev_cap) = self.last_cap_mbps {
                        // Gently bound burst overshoot using the previously learned cap.
                        captured = captured.min((prev_cap * 1.15).max(self.min_cap_mbps));
                    }
                    self.mode = LinkMode::Locked;
                    self.cap_mbps = Some(captured);
                    self.last_cap_mbps = Some(captured);
                    self.bloat_ceiling_mbps = Some(basis.max(self.min_cap_mbps));
                    "capture_isp_bloat"
                }
                LinkMode::Locked => {
                    if !inp.has_local_qdisc {
                        // In read-only shadow mode we do not actually throttle traffic,
                        // so repeating closed-loop cuts collapses cap to min_cap_mbps.
                        // Smoothly track the observed bloated-rate knee instead.
                        let est = (basis * self.capture_factor).max(self.min_cap_mbps);
                        let cur = self.cap_mbps.unwrap_or(est);
                        let next = (cur * 0.75 + est * 0.25).max(self.min_cap_mbps);
                        self.cap_mbps = Some(next);
                        self.last_cap_mbps = Some(next);
                        "shadow_track_bloat"
                    } else {
                        let cur = self.cap_mbps.unwrap_or(basis);
                        let ceiling = match self.bloat_ceiling_mbps {
                            Some(prev) if basis < prev * 0.90 => prev * 0.70 + basis * 0.30,
                            _ => basis.max(self.min_cap_mbps),
                        };
                        self.bloat_ceiling_mbps = Some(ceiling);
                        // Avoid single-tick cliff dives when a transient low-rate dip
                        // occurs well below the current cap; converge toward 90% of
                        // the learned ceiling (or gently step down by cut_factor).
                        let next = if cur >= ceiling {
                            (ceiling * self.cut_factor).max(self.min_cap_mbps)
                        } else {
                            (cur * self.cut_factor).max(self.min_cap_mbps)
                        };
                        self.cap_mbps = Some(next);
                        self.last_cap_mbps = Some(next);
                        "cut_isp_bloat"
                    }
                }
            };
            self.cooldown = self.cooldown_ticks;
            return self.decision(reason);
        }

        if self.mode == LinkMode::Locked && calm {
            self.capture_streak = 0;
            self.local_hold_streak = 0;
            if let Some(cap) = self.cap_mbps {
                if inp.rate_mbps >= cap * 0.80 {
                    self.clean_sat_streak = self.clean_sat_streak.saturating_add(1);
                    let near_ceiling = self
                        .bloat_ceiling_mbps
                        .is_some_and(|ceil| cap >= ceil * 0.85 && cap <= ceil * 1.05);
                    if let Some(ceil) = self.bloat_ceiling_mbps {
                        if cap > ceil * 1.05 {
                            // Cleanly pushed past the old ceiling (e.g. ISP upgrade).
                            self.bloat_ceiling_mbps = None;
                        }
                    }
                    let (req_streak, step_factor) = if near_ceiling {
                        (16, 1.008) // slow probe near learned ISP wall (~4s per +0.8%)
                    } else {
                        (self.cooldown_ticks, self.ramp_factor)
                    };
                    if self.clean_sat_streak >= req_streak && self.cooldown == 0 {
                        let next = (cap * step_factor).max(self.min_cap_mbps);
                        self.cap_mbps = Some(next);
                        self.last_cap_mbps = Some(next);
                        self.clean_sat_streak = 0;
                        self.cooldown = self.cooldown_ticks;
                        return self.decision("ramp_clean_sat");
                    }
                } else {
                    self.clean_sat_streak = 0;
                }
            }
            return self.decision("locked_ok");
        }

        self.capture_streak = 0;
        self.clean_sat_streak = 0;
        self.local_hold_streak = 0;
        self.decision(if self.mode == LinkMode::Free { "free_ok" } else { "locked_hold" })
    }

    fn decision(&self, reason: &'static str) -> DirectionDecision {
        DirectionDecision {
            mode: self.mode,
            cap_mbps: self.cap_mbps,
            smooth_mbps: self.smooth_mbps,
            peak_mbps: self.peak_mbps,
            last_cap_mbps: self.last_cap_mbps,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoothed_capture_dampens_start_burst_and_respects_local_queue() {
        let mut c = ShadowController::default();
        // Low load with spike -> ignored
        let d0 = c.step(DirectionInput {
            rate_mbps: 0.8,
            peer_rate_mbps: 0.0,
            delay_delta_ms: Some(40.0),
            has_local_qdisc: false,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        assert_eq!(d0.mode, LinkMode::Free);
        assert_eq!(d0.reason, "idle");

        // Ramp tick before token-bucket burst (like real 55M -> 103.6M trace)
        c.step(DirectionInput {
            rate_mbps: 55.0,
            peer_rate_mbps: 1.5,
            delay_delta_ms: Some(0.5),
            has_local_qdisc: false,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });

        // First 2 congested ticks only confirm; 3rd triggers capture using smoothed mean.
        assert_eq!(
            c.step(DirectionInput {
                rate_mbps: 103.6,
                peer_rate_mbps: 2.0,
                delay_delta_ms: Some(28.3),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            })
            .reason,
            "free_confirm"
        );
        assert_eq!(
            c.step(DirectionInput {
                rate_mbps: 103.6,
                peer_rate_mbps: 2.0,
                delay_delta_ms: Some(28.3),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            })
            .reason,
            "free_confirm"
        );
        let d1 = c.step(DirectionInput {
            rate_mbps: 103.6,
            peer_rate_mbps: 2.0,
            delay_delta_ms: Some(28.3),
            has_local_qdisc: true,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        assert_eq!(d1.mode, LinkMode::Locked);
        assert_eq!(d1.reason, "capture_isp_bloat");
        let expected = ((55.0 + 103.6 + 103.6 + 103.6) / 4.0) * 0.88;
        assert!((d1.cap_mbps.unwrap() - expected).abs() < 1e-6);
        assert_eq!(d1.last_cap_mbps, d1.cap_mbps);

        // Local queue busy -> do NOT cut!
        let d2 = c.step(DirectionInput {
            rate_mbps: 68.0,
            peer_rate_mbps: 1.5,
            delay_delta_ms: Some(20.0),
            has_local_qdisc: true,
            local_backlog_bytes: 12_000,
            local_drops_delta: 1,
        });
        assert_eq!(d2.reason, "hold_local_queue");
        assert!((d2.cap_mbps.unwrap() - expected).abs() < 1e-6);

        // Active shaper with clean local queue -> still performs closed-loop cut.
        let mut saw_cut = false;
        let mut d3 = d2;
        for _ in 0..4 {
            d3 = c.step(DirectionInput {
                rate_mbps: 68.0,
                peer_rate_mbps: 1.5,
                delay_delta_ms: Some(22.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
            if d3.reason == "cut_isp_bloat" {
                saw_cut = true;
            }
        }
        assert!(saw_cut);
        assert!(d3.cap_mbps.unwrap() < expected);
    }

    #[test]
    fn shadow_mode_tracks_bloat_knee_instead_of_collapsing_to_floor() {
        let mut c = ShadowController::default();
        // Initial capture during ramp-up at ~55M -> 80.9M
        c.step(DirectionInput {
            rate_mbps: 55.4,
            peer_rate_mbps: 1.2,
            delay_delta_ms: Some(0.5),
            has_local_qdisc: false,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        let first = {
            let mut d = c.decision("init");
            for _ in 0..3 {
                d = c.step(DirectionInput {
                    rate_mbps: 80.9,
                    peer_rate_mbps: 1.8,
                    delay_delta_ms: Some(31.8),
                    has_local_qdisc: false,
                    local_backlog_bytes: 0,
                    local_drops_delta: 0,
                });
            }
            d
        };
        assert_eq!(first.mode, LinkMode::Locked);

        // Replay 120 ticks (~30s) of sustained 103.6M ISP bloat in shadow mode.
        let mut last = first;
        for _ in 0..120 {
            last = c.step(DirectionInput {
                rate_mbps: 103.6,
                peer_rate_mbps: 2.3,
                delay_delta_ms: Some(60.0),
                has_local_qdisc: false,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
        }
        let cap = last.cap_mbps.unwrap();
        assert!(cap > 88.0 && cap < 93.0, "expected ~91.2 Mbps knee, got {cap}");
        assert!(matches!(last.reason, "shadow_track_bloat" | "cooldown"));
    }

    #[test]
    fn ack_return_traffic_and_rtt_fallback_do_not_falsely_lock_ul() {
        // Transient OWD drop on confirmed Type-13 reflector must not feed RTT bloat to UL/DL.
        assert_eq!(
            resolve_direction_delays(None, None, Some(115.2), 103.6, 2.4, true, 1, 12),
            (None, None)
        );
        // Persistent OWD outage or RTT-only mode gates out asymmetric direction.
        assert_eq!(
            resolve_direction_delays(None, None, Some(115.2), 103.6, 2.4, true, 12, 12),
            (Some(115.2), None)
        );
        assert_eq!(
            resolve_direction_delays(None, None, Some(40.0), 1.5, 45.0, false, 0, 12),
            (None, Some(40.0))
        );
        // Real OWD samples pass through unmodified.
        assert_eq!(
            resolve_direction_delays(Some(85.8), Some(0.9), Some(82.6), 103.6, 3.1, true, 0, 12),
            (Some(85.8), Some(0.9))
        );

        // Even if delay spikes reach UL, ~2.8 Mbps TCP ACK return traffic during
        // 103.6 Mbps download stays below the 4.5% peer ACK floor.
        let mut ul = ShadowController::default();
        let d = ul.step(DirectionInput {
            rate_mbps: 2.8,
            peer_rate_mbps: 103.6,
            delay_delta_ms: Some(115.0),
            has_local_qdisc: false,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        assert_eq!(d.mode, LinkMode::Free);
        assert_eq!(d.reason, "idle");
    }

    #[test]
    fn ramps_when_clean_and_holds_cap_longer_on_short_idle() {
        let mut c = ShadowController::default();
        let mut d1 = c.decision("init");
        for _ in 0..3 {
            d1 = c.step(DirectionInput {
                rate_mbps: 50.0,
                peer_rate_mbps: 1.0,
                delay_delta_ms: Some(25.0),
                has_local_qdisc: false,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
        }
        let cap0 = d1.cap_mbps.unwrap();

        let mut ramped = false;
        let mut last = d1;
        // Near learned ceiling (cap0 = 0.88 * ceiling), ramping waits 16 clean ticks (~4s).
        for _ in 0..16 {
            last = c.step(DirectionInput {
                rate_mbps: 42.0,
                peer_rate_mbps: 1.0,
                delay_delta_ms: Some(2.0),
                has_local_qdisc: false,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
            if last.reason == "ramp_clean_sat" {
                ramped = true;
            }
        }
        assert!(ramped);
        assert!(last.cap_mbps.unwrap() > cap0);

        // Short idle (60 ticks) must keep LOCKED without relaxing yet.
        for _ in 0..60 {
            let d = c.step(DirectionInput {
                rate_mbps: 0.2,
                peer_rate_mbps: 0.0,
                delay_delta_ms: Some(0.0),
                has_local_qdisc: false,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
            assert_eq!(d.mode, LinkMode::Locked);
            assert_eq!(d.reason, "idle");
        }

        // Sustained idle eventually relaxes gently while keeping last_cap_mbps.
        let mut saw_relax = false;
        let mut last_idle = last;
        for _ in 0..100 {
            last_idle = c.step(DirectionInput {
                rate_mbps: 0.2,
                peer_rate_mbps: 0.0,
                delay_delta_ms: Some(0.0),
                has_local_qdisc: false,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
            if last_idle.reason == "relax_idle" || last_idle.reason == "relax_to_free" {
                saw_relax = true;
            }
        }
        assert!(saw_relax);
        assert!(last_idle.last_cap_mbps.is_some());
    }

    #[test]
    fn active_mode_flattens_ceiling_sawtooth_and_avoids_low_dip_cliff() {
        let mut c = ShadowController::with_min_cap(5.0);
        // Capture initial ISP bloat at 103.6M -> ceiling=103.6, cap=~91.2.
        let mut cap0 = 0.0;
        for _ in 0..3 {
            if let Some(cap) = c
                .step(DirectionInput {
                    rate_mbps: 103.6,
                    peer_rate_mbps: 2.5,
                    delay_delta_ms: Some(32.0),
                    has_local_qdisc: true,
                    local_backlog_bytes: 0,
                    local_drops_delta: 0,
                })
                .cap_mbps
            {
                cap0 = cap;
            }
        }
        assert!((cap0 - 103.6 * 0.88).abs() < 1e-6);

        // 40 clean saturated ticks (~10s) near ceiling must ramp gently (not past 103.6M!).
        let mut last = c.decision("init");
        for _ in 0..40 {
            last = c.step(DirectionInput {
                rate_mbps: 91.0,
                peer_rate_mbps: 2.5,
                delay_delta_ms: Some(1.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
        }
        let ramped = last.cap_mbps.unwrap();
        assert!(
            ramped > cap0 && ramped < 96.0,
            "expected gentle probe near ceiling (91..96), got {ramped}"
        );

        // Single low-rate dip bloat tick (52.7M) must not cliff-dive cap to 44.8M.
        let after_dip = c
            .step(DirectionInput {
                rate_mbps: 52.7,
                peer_rate_mbps: 1.5,
                delay_delta_ms: Some(29.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            })
            .cap_mbps
            .unwrap();
        assert!(
            after_dip > 75.0,
            "single low-rate dip caused cliff cut to {after_dip}"
        );
    }

    #[test]
    fn ignores_single_tick_jitter_blip_before_capture() {
        let mut c = ShadowController::with_min_cap(5.0);
        // Replay daily browsing blip: 29M @ +46.66ms for 1 tick -> must stay FREE.
        let d1 = c.step(DirectionInput {
            rate_mbps: 29.0,
            peer_rate_mbps: 1.0,
            delay_delta_ms: Some(46.66),
            has_local_qdisc: true,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        assert_eq!(d1.mode, LinkMode::Free);
        assert_eq!(d1.reason, "free_confirm");
        // Clean next tick resets streak.
        let d2 = c.step(DirectionInput {
            rate_mbps: 12.0,
            peer_rate_mbps: 0.5,
            delay_delta_ms: Some(1.0),
            has_local_qdisc: true,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        assert_eq!(d2.mode, LinkMode::Free);
        assert_eq!(d2.reason, "free_ok");
        // 3 consecutive congested ticks do capture.
        let mut d3 = d2;
        for _ in 0..3 {
            d3 = c.step(DirectionInput {
                rate_mbps: 100.0,
                peer_rate_mbps: 2.5,
                delay_delta_ms: Some(30.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
        }
        assert_eq!(d3.mode, LinkMode::Locked);
        assert_eq!(d3.reason, "capture_isp_bloat");
    }

    #[test]
    fn ignores_draining_tail_and_clears_stale_cap_on_relax_to_free() {
        let mut c = ShadowController::with_min_cap(5.0);
        // Active ~100M download before trailing off to 12M tail with lingering bloat.
        for _ in 0..3 {
            c.step(DirectionInput {
                rate_mbps: 100.0,
                peer_rate_mbps: 2.0,
                delay_delta_ms: Some(1.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
        }
        let tail = c.step(DirectionInput {
            rate_mbps: 12.04,
            peer_rate_mbps: 0.5,
            delay_delta_ms: Some(16.6),
            has_local_qdisc: true,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        assert_eq!(tail.mode, LinkMode::Free);
        assert_eq!(tail.reason, "free_draining");
        assert!(tail.last_cap_mbps.is_none());

        // Lock legitimately at ~15M, then idle all the way to relax_to_free.
        let mut c2 = ShadowController::with_min_cap(5.0);
        for _ in 0..3 {
            c2.step(DirectionInput {
                rate_mbps: 12.0,
                peer_rate_mbps: 0.5,
                delay_delta_ms: Some(25.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
        }
        assert!(c2.decision("chk").last_cap_mbps.is_some());
        let mut freed = false;
        for _ in 0..400 {
            let d = c2.step(DirectionInput {
                rate_mbps: 0.1,
                peer_rate_mbps: 0.0,
                delay_delta_ms: Some(0.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
            if d.reason == "relax_to_free" {
                freed = true;
                assert!(d.last_cap_mbps.is_none());
                break;
            }
        }
        assert!(freed, "expected controller to relax back to FREE");

        // Fresh 100M download must not be clamped to the old ~10.6M cap.
        let mut fresh = c2.decision("chk");
        for _ in 0..3 {
            fresh = c2.step(DirectionInput {
                rate_mbps: 100.0,
                peer_rate_mbps: 2.5,
                delay_delta_ms: Some(35.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
        }
        assert_eq!(fresh.mode, LinkMode::Locked);
        assert!(
            fresh.cap_mbps.unwrap() > 80.0,
            "stale cap poisoned fresh download: {:?}",
            fresh.cap_mbps
        );
    }

    #[test]
    fn breaks_dual_queue_deadlock_on_sustained_severe_bloat() {
        let mut c = ShadowController::with_min_cap(5.0);
        // Lock at 102.5M (just above ISP wire wall).
        for _ in 0..3 {
            c.step(DirectionInput {
                rate_mbps: 103.6,
                peer_rate_mbps: 4.0,
                delay_delta_ms: Some(26.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
        }
        // Push cap up via several ticks to simulate sitting on the ISP wall at 102.5M.
        for _ in 0..4 {
            let d = c.step(DirectionInput {
                rate_mbps: 103.6,
                peer_rate_mbps: 4.0,
                delay_delta_ms: Some(1.0),
                has_local_qdisc: true,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
            let _ = d;
        }
        let before = c.decision("pre").cap_mbps.unwrap();

        // First 3 ticks of severe bloat with busy local fq_codel still hold.
        for _ in 0..3 {
            let d = c.step(DirectionInput {
                rate_mbps: 103.6,
                peer_rate_mbps: 4.5,
                delay_delta_ms: Some(80.0),
                has_local_qdisc: true,
                local_backlog_bytes: 350_000,
                local_drops_delta: 20,
            });
            assert_eq!(d.reason, "hold_local_queue");
        }
        // 4th consecutive severe tick breaks the deadlock and cuts cap.
        let d4 = c.step(DirectionInput {
            rate_mbps: 103.6,
            peer_rate_mbps: 4.5,
            delay_delta_ms: Some(80.0),
            has_local_qdisc: true,
            local_backlog_bytes: 350_000,
            local_drops_delta: 20,
        });
        assert_eq!(d4.reason, "cut_isp_bloat");
        assert!(d4.cap_mbps.unwrap() < before);
    }
}
