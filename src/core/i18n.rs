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
    pub auto_reboot: &'static str,
    pub qr_button: &'static str,
    pub qr_title: &'static str,
    pub new_client: &'static str,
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
            autostart: "Autostart saat login (Task Scheduler, hak tertinggi)",
            autostart_unknown: "Status autostart belum terbaca (schtasks).",
            auto_start: "Nyalakan hotspot otomatis saat aplikasi autostart",
            clients_label: "Klien terhubung",
            no_clients: "Belum ada klien.",
            col_name: "Nama",
            col_status: "Status",
            settings: "Pengaturan",
            close: "Tutup",
            footer_close: "Tutup jendela meminimalkan ke tray. Menu tray Keluar menghentikan hotspot dulu.",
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
            auto_reboot: "Reboot otomatis bila upstream putus lama (watchdog)",
            qr_button: "QR WiFi",
            qr_title: "Scan untuk gabung WiFi",
            new_client: "Hotspot Repeater Rust: klien baru terhubung",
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
            autostart: "Autostart at login (Task Scheduler, highest privileges)",
            autostart_unknown: "Autostart status not readable yet (schtasks).",
            auto_start: "Turn the hotspot on automatically when the app autostarts",
            clients_label: "Connected clients",
            no_clients: "No clients yet.",
            col_name: "Name",
            col_status: "Status",
            settings: "Settings",
            close: "Close",
            footer_close: "Closing the window minimizes to tray. Tray menu Quit stops the hotspot first.",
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
            auto_reboot: "Auto-reboot if upstream stays down (watchdog)",
            qr_button: "WiFi QR",
            qr_title: "Scan to join WiFi",
            new_client: "Hotspot Repeater Rust: new client connected",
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
    }
}
