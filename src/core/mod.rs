//! Logika inti murni: tanpa API Windows, bisa diuji di Linux.

// config/clients/hotspot belum dipakai binary (GUI menyusul di task
// berikutnya); validate sudah dipakai CLI di main.rs.
pub mod api;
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
pub mod portal;
pub mod qr;
pub mod queuetree;
pub mod router;
pub mod schedule;
pub mod traffic;
pub mod service_mode;
// Pemakai usage adalah service Windows; di Linux hanya tesnya.
#[allow(dead_code)]
pub mod usage;
pub mod validate;
pub mod watchdog;
pub mod ytlimit;
