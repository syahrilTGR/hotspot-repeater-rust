//! Jadwal jam malam per perangkat: jendela waktu lokal
//! (HH:MM) saat trafik NAT satu MAC di-pause, lease DHCP
//! tetap utuh. Logika murni tanpa API Windows supaya bisa
//! diuji di Linux; service hanya memasok menit lokal saat ini
//! dan menerapkan hasilnya ke pause runtime yang sudah ada.
//!
//! Semantik jendela: `start` inklusif, `end` eksklusif.
//! `22:00`-`06:00` berarti terblokir mulai tepat 22:00 sampai
//! tepat sebelum 06:00, melewati tengah malam (wrap).
//! `start == end` ditolak validasi (ambigu: kosong atau 24
//! jam?) dan tidak pernah aktif bila lolos dari config manual.

use crate::core::clients::{format_mac, parse_mac};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const DEFAULT_NIGHT_START: &str = "22:00";
pub const DEFAULT_NIGHT_END: &str = "06:00";

/// Satu jadwal jam malam untuk satu MAC.
/// `mac` format "AA-BB-CC-DD-EE-FF", `start`/`end` "HH:MM"
/// waktu lokal. Entri parsial di JSON mengisi default:
/// enabled=true, 22:00-06:00.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NightSchedule {
    pub mac: String,
    pub enabled: bool,
    pub start: String,
    pub end: String,
}

impl Default for NightSchedule {
    fn default() -> Self {
        Self {
            mac: String::new(),
            enabled: true,
            start: DEFAULT_NIGHT_START.into(),
            end: DEFAULT_NIGHT_END.into(),
        }
    }
}

impl NightSchedule {
    pub fn mac_bytes(&self) -> Option<[u8; 6]> {
        parse_mac(&self.mac)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.mac_bytes().is_none() {
            return Err(format!("MAC jadwal jam malam tidak valid: {}", self.mac));
        }
        let start = parse_hhmm(&self.start).ok_or_else(|| {
            format!("jam mulai jadwal harus HH:MM (00:00-23:59), bukan {:?}", self.start)
        })?;
        let end = parse_hhmm(&self.end).ok_or_else(|| {
            format!("jam selesai jadwal harus HH:MM (00:00-23:59), bukan {:?}", self.end)
        })?;
        if start == end {
            return Err(
                "jam mulai dan selesai jadwal tidak boleh sama (jendela kosong/24 jam ambigu)"
                    .into(),
            );
        }
        Ok(())
    }

    /// Aktif pada menit lokal `minutes` (0..1440)? Jadwal mati,
    /// jam tidak valid, atau start==end tidak pernah aktif:
    /// config rusak tidak boleh memblokir perangkat selamanya.
    pub fn is_active_at(&self, minutes: u16) -> bool {
        if !self.enabled {
            return false;
        }
        match (parse_hhmm(&self.start), parse_hhmm(&self.end)) {
            (Some(start), Some(end)) => window_active(start, end, minutes),
            _ => false,
        }
    }

    /// Label jendela ternormalisasi "22:00-06:00" untuk GUI/log.
    pub fn window_label(&self) -> String {
        let fmt = |text: &str| match parse_hhmm(text) {
            Some(m) => format_hhmm(m),
            None => text.to_string(),
        };
        format!("{}-{}", fmt(&self.start), fmt(&self.end))
    }
}

/// Label editor jam malam: nama perangkat klien target bila
/// hostname DHCP dikenal, MAC penuh bila tidak. Nama kosong/
/// hanya spasi dianggap tidak dikenal.
pub fn schedule_editor_label(
    base: &str,
    mac: &str,
    hostname: Option<&str>,
) -> String {
    let name = hostname
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(mac);
    format!("{} {name}:", base.trim_end_matches(':'))
}

/// Parse "HH:MM" (jam boleh 1-2 digit, menit tepat 2 digit)
/// menjadi menit sejak tengah malam. Di luar itu `None`.
pub fn parse_hhmm(text: &str) -> Option<u16> {
    let text = text.trim();
    let (hour, minute) = text.split_once(':')?;
    if hour.is_empty() || hour.len() > 2 || minute.len() != 2 {
        return None;
    }
    if !hour.bytes().all(|b| b.is_ascii_digit())
        || !minute.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hour: u16 = hour.parse().ok()?;
    let minute: u16 = minute.parse().ok()?;
    if hour > 23 || minute > 59 {
        return None;
    }
    Some(hour * 60 + minute)
}

pub fn format_hhmm(minutes: u16) -> String {
    format!("{:02}:{:02}", (minutes / 60) % 24, minutes % 60)
}

/// Inti jendela waktu: start inklusif, end eksklusif, wrap
/// melewati tengah malam bila start > end.
pub fn window_active(start: u16, end: u16, minutes: u16) -> bool {
    let minutes = minutes % 1440;
    if start < end {
        minutes >= start && minutes < end
    } else if start > end {
        minutes >= start || minutes < end
    } else {
        false
    }
}

/// MAC yang jadwalnya sedang aktif pada menit ini.
pub fn active_schedule_macs(
    schedules: &[NightSchedule],
    minutes: u16,
) -> HashSet<[u8; 6]> {
    schedules
        .iter()
        .filter(|s| s.is_active_at(minutes))
        .filter_map(|s| s.mac_bytes())
        .collect()
}

/// Pause efektif = pause manual OR jadwal aktif. Urutan
/// deterministik (manual dulu sesuai urutan config, lalu MAC
/// jadwal terurut) dan tanpa duplikat, supaya log/perbandingan
/// stabil. Resume manual tidak membuka blokir jadwal, dan
/// jadwal selesai tidak membuka pause manual.
pub fn effective_paused_macs(
    manual: &[[u8; 6]],
    schedules: &[NightSchedule],
    minutes: u16,
) -> Vec<[u8; 6]> {
    let mut out: Vec<[u8; 6]> = Vec::new();
    for mac in manual {
        if !out.contains(mac) {
            out.push(*mac);
        }
    }
    let mut scheduled: Vec<[u8; 6]> =
        active_schedule_macs(schedules, minutes).into_iter().collect();
    scheduled.sort();
    for mac in scheduled {
        if !out.contains(&mac) {
            out.push(mac);
        }
    }
    out
}

/// Transisi himpunan MAC jadwal-aktif: (baru masuk jendela,
/// baru keluar jendela), masing-masing terurut untuk log.
pub fn schedule_transitions(
    previous: &HashSet<[u8; 6]>,
    current: &HashSet<[u8; 6]>,
) -> (Vec<[u8; 6]>, Vec<[u8; 6]>) {
    let mut entered: Vec<[u8; 6]> =
        current.difference(previous).copied().collect();
    let mut exited: Vec<[u8; 6]> =
        previous.difference(current).copied().collect();
    entered.sort();
    exited.sort();
    (entered, exited)
}

/// Saring jadwal dari config menjadi yang sah saja, MAC/jam
/// ternormalisasi, duplikat MAC: entri terakhir menang.
/// Entri tidak valid dibuang (service mencatat jumlahnya),
/// bukan menggagalkan Start.
pub fn sanitized_schedules(schedules: &[NightSchedule]) -> Vec<NightSchedule> {
    let mut out: Vec<NightSchedule> = Vec::new();
    for schedule in schedules {
        if schedule.validate().is_err() {
            continue;
        }
        let normalized = NightSchedule {
            mac: format_mac(schedule.mac_bytes().unwrap()),
            enabled: schedule.enabled,
            start: format_hhmm(parse_hhmm(&schedule.start).unwrap()),
            end: format_hhmm(parse_hhmm(&schedule.end).unwrap()),
        };
        out.retain(|s: &NightSchedule| s.mac != normalized.mac);
        out.push(normalized);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(mac: &str, enabled: bool, start: &str, end: &str) -> NightSchedule {
        NightSchedule {
            mac: mac.into(),
            enabled,
            start: start.into(),
            end: end.into(),
        }
    }

    fn at(text: &str) -> u16 {
        parse_hhmm(text).unwrap()
    }

    const MAC_A: &str = "AA-BB-CC-DD-EE-01";
    const MAC_B: &str = "AA-BB-CC-DD-EE-02";

    #[test]
    fn overnight_window_boundaries() {
        let s = sched(MAC_A, true, "22:00", "06:00");
        assert!(!s.is_active_at(at("21:59")));
        assert!(s.is_active_at(at("22:00"))); // start inklusif
        assert!(s.is_active_at(at("23:59")));
        assert!(s.is_active_at(at("00:00")));
        assert!(s.is_active_at(at("05:59")));
        assert!(!s.is_active_at(at("06:00"))); // end eksklusif
        assert!(!s.is_active_at(at("12:00")));
    }

    #[test]
    fn same_day_window_boundaries() {
        let s = sched(MAC_A, true, "13:00", "15:30");
        assert!(!s.is_active_at(at("12:59")));
        assert!(s.is_active_at(at("13:00")));
        assert!(s.is_active_at(at("15:29")));
        assert!(!s.is_active_at(at("15:30")));
        assert!(!s.is_active_at(at("00:00")));
    }

    #[test]
    fn disabled_and_invalid_never_active() {
        assert!(!sched(MAC_A, false, "22:00", "06:00").is_active_at(at("23:00")));
        assert!(!sched(MAC_A, true, "bukan-jam", "06:00").is_active_at(at("23:00")));
        assert!(!sched(MAC_A, true, "22:00", "25:00").is_active_at(at("23:00")));
        // start == end: tidak aktif dan ditolak validasi.
        let equal = sched(MAC_A, true, "22:00", "22:00");
        assert!(!equal.is_active_at(at("22:00")));
        assert!(equal.validate().is_err());
        assert!(sched("bukan-mac", true, "22:00", "06:00").validate().is_err());
        assert!(sched(MAC_A, true, "22:00", "06:00").validate().is_ok());
    }

    #[test]
    fn parse_hhmm_strictness() {
        assert_eq!(parse_hhmm("22:00"), Some(1320));
        assert_eq!(parse_hhmm("0:00"), Some(0));
        assert_eq!(parse_hhmm(" 7:05 "), Some(425));
        assert_eq!(parse_hhmm("23:59"), Some(1439));
        assert_eq!(parse_hhmm("24:00"), None);
        assert_eq!(parse_hhmm("22:60"), None);
        assert_eq!(parse_hhmm("22"), None);
        assert_eq!(parse_hhmm("22:0"), None);
        assert_eq!(parse_hhmm("22:000"), None);
        assert_eq!(parse_hhmm("-1:00"), None);
        assert_eq!(parse_hhmm(""), None);
        assert_eq!(format_hhmm(425), "07:05");
        assert_eq!(format_hhmm(0), "00:00");
    }

    #[test]
    fn effective_pause_is_manual_or_schedule() {
        let a = parse_mac(MAC_A).unwrap();
        let b = parse_mac(MAC_B).unwrap();
        let schedules = vec![sched(MAC_B, true, "22:00", "06:00")];
        // Malam: manual A + jadwal B.
        assert_eq!(
            effective_paused_macs(&[a], &schedules, at("23:00")),
            vec![a, b]
        );
        // Siang: jadwal selesai, pause manual A tetap.
        assert_eq!(
            effective_paused_macs(&[a], &schedules, at("12:00")),
            vec![a]
        );
        // Resume manual saat jadwal aktif: B tetap terblokir.
        assert_eq!(
            effective_paused_macs(&[], &schedules, at("23:00")),
            vec![b]
        );
        // Manual + jadwal MAC sama: satu entri.
        assert_eq!(
            effective_paused_macs(&[b], &schedules, at("23:00")),
            vec![b]
        );
        assert!(effective_paused_macs(&[], &[], at("23:00")).is_empty());
    }

    #[test]
    fn transitions_entered_and_exited_sorted() {
        let a = parse_mac(MAC_A).unwrap();
        let b = parse_mac(MAC_B).unwrap();
        let prev: HashSet<_> = [a].into_iter().collect();
        let now: HashSet<_> = [b].into_iter().collect();
        assert_eq!(schedule_transitions(&prev, &now), (vec![b], vec![a]));
        assert_eq!(
            schedule_transitions(&now, &now),
            (Vec::new(), Vec::new())
        );
    }

    #[test]
    fn sanitized_normalizes_dedupes_and_drops_invalid() {
        let out = sanitized_schedules(&[
            sched("aa:bb:cc:dd:ee:01", true, "7:05", "8:00"),
            sched("bukan-mac", true, "22:00", "06:00"),
            sched(MAC_B, true, "22:00", "22:00"),
            // Duplikat MAC_A: entri terakhir menang.
            sched(MAC_A, false, "22:00", "06:00"),
        ]);
        assert_eq!(
            out,
            vec![sched(MAC_A, false, "22:00", "06:00")]
        );
    }

    #[test]
    fn editor_label_prefers_hostname_and_falls_back_to_mac() {
        assert_eq!(
            schedule_editor_label(
                "Jam malam:",
                "AA-BB-CC-DD-CE-EB",
                Some("Device-1"),
            ),
            "Jam malam Device-1:"
        );
        assert_eq!(
            schedule_editor_label("Jam malam:", "AA-BB-CC-DD-CE-EB", None),
            "Jam malam AA-BB-CC-DD-CE-EB:"
        );
        assert_eq!(
            schedule_editor_label(
                "Night:",
                "AA-BB-CC-DD-CE-EB",
                Some("  "),
            ),
            "Night AA-BB-CC-DD-CE-EB:"
        );
    }

    #[test]
    fn partial_json_entry_defaults() {
        let s: NightSchedule =
            serde_json::from_str(r#"{"mac":"AA-BB-CC-DD-EE-01"}"#).unwrap();
        assert!(s.enabled);
        assert_eq!(s.start, "22:00");
        assert_eq!(s.end, "06:00");
        assert_eq!(s.window_label(), "22:00-06:00");
    }
}
