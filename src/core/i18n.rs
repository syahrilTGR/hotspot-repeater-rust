//! String GUI dua bahasa. Murni, teruji di Linux; app.rs hanya
//! memasang teks ini ke kontrol. Pesan error service/log tetap
//! Bahasa Indonesia (diagnostik), label/status GUI mengikuti
//! pilihan user.

use crate::core::config::Language;

pub struct Strings {
    pub subtitle_router: &'static str,
    pub subtitle_ics: &'static str,
    pub banner: &'static str,
    pub restart_admin: &'static str,
    pub password: &'static str,
    pub show: &'static str,
    pub language: &'static str,
    pub save: &'static str,
    pub autostart: &'static str,
    pub autostart_unknown: &'static str,
    pub auto_start: &'static str,
    pub clients_label: &'static str,
    pub no_clients: &'static str,
    pub col_name: &'static str,
    pub col_status: &'static str,
    pub settings: &'static str,
    pub close: &'static str,
    pub footer_close: &'static str,
    /// Footer GUI klien service: Keluar hanya menutup GUI,
    /// hotspot milik service tetap jalan (beda legacy).
    pub footer_close_service: &'static str,
    pub loading: &'static str,
    pub active: &'static str,
    pub hotspot_down: &'static str,
    pub can_stop: &'static str,
    pub hotspot_off: &'static str,
    pub upstream_down: &'static str,
    pub sharing_router_active: &'static str,
    pub sharing_router_inactive: &'static str,
    pub sharing_router_unknown: &'static str,
    pub sharing_ics_active: &'static str,
    pub sharing_ics_inactive: &'static str,
    pub sharing_ics_unknown: &'static str,
    pub upstream_auto: &'static str,
    pub adapter_down: &'static str,
    pub adapter_missing: &'static str,
    pub saved: &'static str,
    pub anti_sleep: &'static str,
    pub wlan_power_saving_off: &'static str,
    pub notify_new_client: &'static str,
    pub notify_upstream: &'static str,
    pub auto_reboot: &'static str,
    pub bandwidth_label: &'static str,
    pub bandwidth_per_client: &'static str,
    pub bandwidth_total: &'static str,
    pub auto_fair: &'static str,
    pub ttl_normalize: &'static str,
    pub dns_label: &'static str,
    pub dns_mode_upstream: &'static str,
    pub dns_mode_adblock: &'static str,
    pub dns_mode_family: &'static str,
    pub dns_mode_custom: &'static str,
    pub dns_note: &'static str,
    pub dns_custom_invalid: &'static str,
    pub schedule_label: &'static str,
    pub schedule_enabled: &'static str,
    pub schedule_set: &'static str,
    pub schedule_remove: &'static str,
    pub schedule_list_label: &'static str,
    pub schedule_none: &'static str,
    pub schedule_on: &'static str,
    pub schedule_off: &'static str,
    pub schedule_status: &'static str,
    pub schedule_pick_client: &'static str,
    pub schedule_invalid: &'static str,
    pub col_today: &'static str,
    pub history_button: &'static str,
    pub history_title: &'static str,
    pub history_devices: &'static str,
    pub history_daily: &'static str,
    pub history_empty: &'static str,
    pub qr_button: &'static str,
    pub qr_title: &'static str,
    pub new_client: &'static str,
    pub upstream_notify_down: &'static str,
    pub upstream_notify_down_reconnect: &'static str,
    pub upstream_notify_down_waiting: &'static str,
    pub upstream_notify_recovered: &'static str,
    pub upstream_notify_recovered_body: &'static str,
    pub upstream_notify_reboot: &'static str,
    pub upstream_notify_reboot_scheduled: &'static str,
    pub upstream_notify_reboot_held: &'static str,
    pub tray_open: &'static str,
    pub tray_quit: &'static str,
}

pub fn strings(lang: Language) -> Strings {
    match lang {
        Language::Id => Strings {
            subtitle_router: "Hotspot Hosted Network + Router NAT dari Wi-Fi voucher.",
            subtitle_ics: "Hotspot Hosted Network + ICS dari Wi-Fi voucher.",
            banner: "Tidak berjalan sebagai Administrator. Start/Stop dan autostart butuh hak admin.",
            restart_admin: "Restart as Administrator",
            password: "Password:",
            show: "Lihat",
            language: "Bahasa:",
            save: "Si&mpan",
            autostart: "Autostart (service saat boot + GUI tray saat login)",
            autostart_unknown: "Status autostart belum terbaca.",
            auto_start: "Nyalakan hotspot otomatis saat service/aplikasi autostart",
            clients_label: "Klien terhubung",
            no_clients: "Belum ada klien.",
            col_name: "Nama",
            col_status: "Status",
            settings: "Pengaturan",
            close: "Tutup",
            footer_close: "Tutup jendela meminimalkan ke tray. Menu tray Keluar menghentikan hotspot dulu.",
            footer_close_service: "Tutup jendela meminimalkan ke tray. Menu tray Keluar hanya menutup GUI; hotspot service tetap jalan.",
            loading: "Memuat status...",
            active: "Hotspot AKTIF",
            hotspot_down: "Hotspot mati di luar aplikasi. Tekan Stop untuk membersihkan, atau Start untuk menyalakan lagi.",
            can_stop: "Hotspot tidak aktif, tapi ada state tersimpan yang belum dibersihkan. Tekan Stop untuk membersihkan, atau Start.",
            hotspot_off: "Hotspot mati.",
            upstream_down: "PUTUS. Hotspot tetap nyala; dicoba lagi tiap",
            sharing_router_active: "Router NAT aktif",
            sharing_router_inactive: "Router NAT belum aktif (dicoba lagi berkala)",
            sharing_router_unknown: "Router NAT belum terverifikasi",
            sharing_ics_active: "ICS aktif",
            sharing_ics_inactive: "ICS belum aktif (dicoba lagi berkala)",
            sharing_ics_unknown: "ICS belum terverifikasi",
            upstream_auto: "(otomatis: Wi-Fi)",
            adapter_down: " (putus)",
            adapter_missing: "(tidak ditemukan)",
            saved: "Konfigurasi tersimpan.",
            anti_sleep: "Cegah sleep selama hotspot aktif",
            wlan_power_saving_off: "Matikan WLAN power saving saat Start",
            notify_new_client: "Notifikasi tray klien baru",
            notify_upstream: "Notifikasi tray upstream putus/pulih",
            auto_reboot: "Reboot otomatis bila upstream putus lama (watchdog)",
            bandwidth_label: "Bandwidth:",
            bandwidth_per_client: "kbps/klien",
            bandwidth_total: "kbps total",
            auto_fair: "Auto-Fair: bagi bandwidth total rata ke klien aktif (0 = mati, limit per arah, Mode Router)",
            ttl_normalize: "Normalisasi TTL paket keluar ke 128 (Mode Router)",
            dns_label: "DNS:",
            dns_mode_upstream: "Upstream voucher (default)",
            dns_mode_adblock: "Adblock \u{2014} AdGuard (94.140.14.14 / 94.140.15.15)",
            dns_mode_family: "Family \u{2014} Cloudflare (1.1.1.3 / 1.0.0.3)",
            dns_mode_custom: "Kustom (IP di kanan)",
            dns_note: "Adblock/Family hanya memakai resolver terfilter, tanpa DNS voucher, supaya filter benar-benar berlaku. Portal login voucher mungkin tidak muncul: login dulu dengan mode Upstream. Berlaku langsung saat Simpan/Tutup untuk query baru; klien lama mungkin perlu reconnect/renew lease. Mode Router saja.",
            dns_custom_invalid: "DNS kustom harus IP IPv4 selain gateway (mis. 94.140.14.14).",
            schedule_label: "Jam malam:",
            schedule_enabled: "Aktif",
            schedule_set: "Terapkan",
            schedule_remove: "Hapus",
            schedule_list_label: "Jadwal:",
            schedule_none: "(belum ada jadwal)",
            schedule_on: "aktif",
            schedule_off: "mati",
            schedule_status: "jam malam",
            schedule_pick_client: "Pilih klien di tabel atau jadwal di daftar dulu untuk mengatur jam malam.",
            schedule_invalid: "Jam malam tidak valid: isi HH:MM (mis. 22:00 dan 06:00), jam mulai dan selesai tidak boleh sama.",
            col_today: "Hari ini",
            history_button: "Riwayat",
            history_title: "Riwayat pemakaian 7 hari",
            history_devices: "7 hari terakhir per perangkat (termasuk hari ini):",
            history_daily: "Per hari:",
            history_empty: "Belum ada riwayat pemakaian. Riwayat tercatat saat Mode Router jalan.",
            qr_button: "QR WiFi",
            qr_title: "Scan untuk gabung WiFi",
            new_client: "Hotspot Repeater Rust: klien baru terhubung",
            upstream_notify_down: "Hotspot Repeater Rust: upstream putus",
            upstream_notify_down_reconnect: "Hotspot tetap nyala. Mencoba menyambung lagi ke Wi-Fi upstream secara berkala.",
            upstream_notify_down_waiting: "Hotspot tetap nyala. Masih terhubung ke Wi-Fi, menunggu gateway/DNS upstream menjawab lagi.",
            upstream_notify_recovered: "Hotspot Repeater Rust: upstream pulih",
            upstream_notify_recovered_body: "Koneksi upstream menjawab lagi; hotspot bisa dipakai kembali.",
            upstream_notify_reboot: "Hotspot Repeater Rust: upstream putus lama",
            upstream_notify_reboot_scheduled: "Reboot otomatis dalam 30 detik untuk memulihkan Wi-Fi. Batalkan dengan shutdown /a.",
            upstream_notify_reboot_held: "Reboot otomatis tidak dijalankan (pengaturan/cooldown/anti-loop). Hotspot tetap nyala dan upstream terus dicoba lagi.",
            tray_open: "Buka",
            tray_quit: "Keluar",
        },
        Language::En => Strings {
            subtitle_router: "Hosted Network hotspot + Router NAT from voucher Wi-Fi.",
            subtitle_ics: "Hosted Network hotspot + ICS from voucher Wi-Fi.",
            banner: "Not running as Administrator. Start/Stop and autostart need admin rights.",
            restart_admin: "Restart as Administrator",
            password: "Password:",
            show: "Show",
            language: "Language:",
            save: "Sa&ve",
            autostart: "Autostart (service at boot + GUI tray at login)",
            autostart_unknown: "Autostart status not readable yet.",
            auto_start: "Turn the hotspot on automatically when the service/app autostarts",
            clients_label: "Connected clients",
            no_clients: "No clients yet.",
            col_name: "Name",
            col_status: "Status",
            settings: "Settings",
            close: "Close",
            footer_close: "Closing the window minimizes to tray. Tray menu Quit stops the hotspot first.",
            footer_close_service: "Closing the window minimizes to tray. Tray menu Quit only closes the GUI; the service hotspot keeps running.",
            loading: "Loading status...",
            active: "Hotspot ACTIVE",
            hotspot_down: "Hotspot stopped outside the app. Press Stop to clean up, or Start to turn it on again.",
            can_stop: "Hotspot is off, but saved state has not been cleaned up. Press Stop to clean up, or Start.",
            hotspot_off: "Hotspot off.",
            upstream_down: "DISCONNECTED. Hotspot stays on; retrying every",
            sharing_router_active: "Router NAT active",
            sharing_router_inactive: "Router NAT not active yet (retrying periodically)",
            sharing_router_unknown: "Router NAT not verified yet",
            sharing_ics_active: "ICS active",
            sharing_ics_inactive: "ICS not active yet (retrying periodically)",
            sharing_ics_unknown: "ICS not verified yet",
            upstream_auto: "(automatic: Wi-Fi)",
            adapter_down: " (disconnected)",
            adapter_missing: "(not found)",
            saved: "Configuration saved.",
            anti_sleep: "Prevent sleep while hotspot is active",
            wlan_power_saving_off: "Disable WLAN power saving on Start",
            notify_new_client: "Tray notification for new clients",
            notify_upstream: "Tray notification for upstream down/recovery",
            auto_reboot: "Auto-reboot if upstream stays down (watchdog)",
            bandwidth_label: "Bandwidth:",
            bandwidth_per_client: "kbps/client",
            bandwidth_total: "kbps total",
            auto_fair: "Auto-Fair: split total bandwidth equally among active clients (0 = off, limit per direction, Router mode)",
            ttl_normalize: "Normalize outbound packet TTL to 128 (Router mode)",
            dns_label: "DNS:",
            dns_mode_upstream: "Voucher upstream (default)",
            dns_mode_adblock: "Adblock \u{2014} AdGuard (94.140.14.14 / 94.140.15.15)",
            dns_mode_family: "Family \u{2014} Cloudflare (1.1.1.3 / 1.0.0.3)",
            dns_mode_custom: "Custom (IP on the right)",
            dns_note: "Adblock/Family use only the filtered resolvers, without the voucher DNS, so the filter actually applies. The voucher login portal may not appear: log in first with Upstream mode. Applies immediately on Save/Close for new queries; existing clients may need to reconnect/renew their lease. Router mode only.",
            dns_custom_invalid: "Custom DNS must be an IPv4 address other than the gateway (e.g. 94.140.14.14).",
            schedule_label: "Night:",
            schedule_enabled: "Enabled",
            schedule_set: "Apply",
            schedule_remove: "Remove",
            schedule_list_label: "Schedules:",
            schedule_none: "(no schedules)",
            schedule_on: "on",
            schedule_off: "off",
            schedule_status: "night",
            schedule_pick_client: "Select a client in the table or a schedule in the list first to set a night schedule.",
            schedule_invalid: "Invalid night schedule: enter HH:MM (e.g. 22:00 and 06:00); start and end must differ.",
            col_today: "Today",
            history_button: "History",
            history_title: "7-day usage history",
            history_devices: "Last 7 days per device (including today):",
            history_daily: "Per day:",
            history_empty: "No usage history yet. Usage is recorded while Router mode runs.",
            qr_button: "WiFi QR",
            qr_title: "Scan to join WiFi",
            new_client: "Hotspot Repeater Rust: new client connected",
            upstream_notify_down: "Hotspot Repeater Rust: upstream disconnected",
            upstream_notify_down_reconnect: "The hotspot stays on. Retrying the upstream Wi-Fi connection periodically.",
            upstream_notify_down_waiting: "The hotspot stays on. Still associated with Wi-Fi, waiting for the upstream gateway/DNS to answer again.",
            upstream_notify_recovered: "Hotspot Repeater Rust: upstream recovered",
            upstream_notify_recovered_body: "The upstream connection is answering again; the hotspot is usable.",
            upstream_notify_reboot: "Hotspot Repeater Rust: upstream down for a long time",
            upstream_notify_reboot_scheduled: "Auto-reboot in 30 seconds to recover Wi-Fi. Cancel with shutdown /a.",
            upstream_notify_reboot_held: "Auto-reboot was not run (settings/cooldown/anti-loop). The hotspot stays on and upstream keeps being retried.",
            tray_open: "Open",
            tray_quit: "Quit",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_languages_have_distinct_labels() {
        let id = strings(Language::Id);
        let en = strings(Language::En);
        assert_eq!(id.language, "Bahasa:");
        assert_eq!(en.language, "Language:");
        assert_ne!(id.save, en.save);
        assert!(id.subtitle_router.contains("Router NAT"));
        assert!(en.subtitle_router.contains("Router NAT"));
        assert!(!id.footer_close.contains("ICS"));
        // Footer service tidak boleh bilang Keluar menghentikan
        // hotspot: di mode klien Keluar hanya menutup GUI.
        assert!(id.footer_close.contains("menghentikan hotspot"));
        assert!(!id.footer_close_service.contains("menghentikan hotspot"));
        assert!(id.footer_close_service.contains("tetap jalan"));
        assert!(en.footer_close.contains("stops the hotspot"));
        assert!(!en.footer_close_service.contains("stops the hotspot"));
        assert!(en.footer_close_service.contains("keeps running"));
        assert_ne!(id.bandwidth_per_client, en.bandwidth_per_client);
        assert!(id.auto_fair.contains("Auto-Fair"));
        assert!(en.auto_fair.contains("Auto-Fair"));
        assert!(id.ttl_normalize.contains("128"));
        assert!(en.ttl_normalize.contains("128"));
        assert_ne!(id.ttl_normalize, en.ttl_normalize);
        assert_ne!(id.dns_mode_upstream, en.dns_mode_upstream);
        assert_ne!(id.dns_mode_custom, en.dns_mode_custom);
        assert!(id.dns_mode_adblock.contains("94.140.14.14"));
        assert!(en.dns_mode_family.contains("1.1.1.3"));
        assert!(id.dns_note.contains("Portal login voucher"));
        assert!(en.dns_note.contains("voucher login portal"));
        assert_ne!(id.schedule_label, en.schedule_label);
        assert_ne!(id.schedule_set, en.schedule_set);
        assert_ne!(id.schedule_remove, en.schedule_remove);
        assert_ne!(id.col_today, en.col_today);
        assert_ne!(id.history_button, en.history_button);
        assert_ne!(id.notify_upstream, en.notify_upstream);
        assert_ne!(id.upstream_notify_down, en.upstream_notify_down);
        assert_ne!(id.upstream_notify_recovered, en.upstream_notify_recovered);
        assert!(id.upstream_notify_reboot_scheduled.contains("shutdown /a"));
        assert!(en.upstream_notify_reboot_scheduled.contains("shutdown /a"));
    }
}
