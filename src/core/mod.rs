//! Logika inti murni: tanpa API Windows, bisa diuji di Linux.

// config/clients/hotspot belum dipakai binary (GUI menyusul di task
// berikutnya); validate sudah dipakai CLI di main.rs.
#[allow(dead_code)]
pub mod clients;
#[allow(dead_code)]
pub mod config;
pub mod control;
pub mod i18n;
#[allow(dead_code)]
pub mod hotspot;
#[allow(dead_code)]
pub mod state;
pub mod qr;
pub mod router;
pub mod validate;
pub mod watchdog;
