mod boxes;
mod coffee;
mod chip_guide;
mod file_menu;
mod guide;
mod tools_menu;
mod tools_views;
mod accounts_table;
mod pro;
mod title_bar;
mod security_views;
mod secret_field;

use secret_field::{secret_field, secret_lines_field, SecretText};
use crate::entry_kind::{kinds, shown_fields, spec};
use umbra_crypto::model::{ATTACHMENT_FIELD, SIGN_IN_FIELD};
use umbra_lang::show;
use crate::tools::generator::{
    generate_alias, generate_passphrase_with, generate_password, generate_password_with, CharSets,
};
use tools_views::GenMode;
use crate::vault_session::{
    firefox_profiles, firefox_source, read_import_file,
    apply_import, fetch_import, recover_tpm_secret_from_codes, reseal_recovered_tpm_binding,
    unlock_vault, FirefoxProfile, ImportError, ImportOutcome,
};
use crate::places;
use crate::vault_backup;
use crate::vault_v2::{self, AttemptGuard, PrintableKit, VaultKind};
use umbra_win::DictionaryAttackInfo;
use chrono::Utc;
use eframe::egui;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use umbra_crypto::{
    CustomField, EntryKind, KdfProfile, SecretString, SlotKind, UnlockedVault, VaultEntrySecret,
};
use umbra_sandbox::protocol::ImportSource;
use zeroize::{Zeroize, Zeroizing};

#[derive(Default, serde::Deserialize, serde::Serialize)]
struct UiSettings {
    vault_path: Option<String>,
    keyfile_path: Option<String>,
    paranoid_kdf: Option<bool>,
    /// Master passwords typed on Umbra's own Windows desktop (Etapa H2). On unless turned off.
    secure_entry: Option<bool>,
    /// The vaults last opened (paths only), newest first.
    recent_vaults: Option<Vec<String>>,
    /// Seconds without activity before the vault locks.
    idle_lock_secs: Option<u64>,
    /// Seconds a copied password stays on the clipboard.
    clipboard_ttl_secs: Option<u64>,
    /// How many backup copies are kept.
    copies_kept: Option<usize>,
    /// "ro" or "en"; without it, the language of Windows.
    language: Option<String>,
    /// "Buy me a coffee": when its window was last shown, and whether its button was pressed.
    coffee_shown_at: Option<i64>,
    coffee_pressed: Option<bool>,
}

/// What a password request on the secure desktop gave.
enum SecureAsk {
    /// The typed text, moved from the secure desktop's locked buffer into another one.
    Got(SecretText),
    Cancelled,
    /// The secure desktop is off or could not be used: ask in the ordinary window.
    UseWindow,
}

/// Why the copy at closing was not made.
fn no_closing_copy(error: umbra_crypto::CryptoError) -> String {
    match error {
        umbra_crypto::CryptoError::ExternalChange => t!("Copia de la închidere nu s-a făcut: fișierul seifului a fost schimbat de alt program cât era deschis. Verifică seiful când îl deschizi din nou.").into(),
        e => tf!("Copia de la închidere nu s-a făcut: {e}"),
    }
}

fn read_ui_settings() -> UiSettings {
    let mut settings = std::fs::read_to_string(places::settings_to_read())
        .ok()
        .and_then(|text| serde_json::from_str::<UiSettings>(&text).ok())
        .unwrap_or_default();
    for path in [&mut settings.vault_path, &mut settings.keyfile_path].into_iter().flatten() {
        *path = places::from_stored(path);
    }
    for path in settings.recent_vaults.iter_mut().flatten() {
        *path = places::from_stored(path);
    }
    settings
}

/// The first screen, and what it says when the vault used until now cannot be found. "Seif nou"
/// without a word would look as if the vault was lost.
fn first_screen(vault: &std::path::Path, recent: &[String], missing: Option<&std::path::Path>) -> (AuthMode, Option<String>) {
    if umbra_crypto::vault_present(vault) {
        return (AuthMode::Unlock, None);
    }
    if let Some(dir) = missing {
        let why = tf!("Folderul cu datele tale nu poate fi găsit acum: „{}”. Dacă e pe rețea sau pe un disc scos, conectează-l și pornește din nou Umbra.", dir.display());
        return (AuthMode::Unlock, Some(why));
    }
    if recent.iter().any(|path| std::path::Path::new(path) == vault) {
        let why = tf!("Seiful nu poate fi găsit acum: „{}”. Dacă e pe rețea sau pe un disc scos, conectează-l și încearcă din nou.", vault.display());
        return (AuthMode::Unlock, Some(why));
    }
    (AuthMode::Create, None)
}

/// The language of the texts, before anything is shown.
pub fn choose_language() {
    umbra_lang::choose(read_ui_settings().language.as_deref());
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum AuthMode {
    Unlock,
    Create,
    Recover,
}

/// One-time display of a recovery code set: one code per screen, as one continuous string the
/// user copies (or writes down), then pastes back as proof it was saved. The set is marked
/// confirmed in the vault only after all three codes; if the window closes earlier, the next
/// unlock shows a new set.
struct Ceremony {
    kit: PrintableKit,
    intro: String,
    current: usize,
    confirming: bool,
    input: String,
    error: Option<String>,
}

impl Ceremony {
    fn new(kit: PrintableKit, intro: impl Into<String>) -> Self {
        Self {
            kit,
            intro: intro.into(),
            current: 0,
            confirming: false,
            input: String::new(),
            error: None,
        }
    }
}

impl Drop for Ceremony {
    fn drop(&mut self) {
        self.input.zeroize();
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NavTab {
    Vault,
    Generator,
    /// "Protecții".
    Security,
    MasterPassword,
    Chip,
    Backups,
    Settings,
}

pub struct UmbraGuiApp {
    // Window / hardening state
    hwnd_isize: Option<isize>,
    anti_capture: bool,

    // Auth / Create / Recover form state
    auth_mode: AuthMode,
    vault_path_str: String,
    keyfile_path_str: String,
    password_input: SecretText,
    confirm_password_input: SecretText,
    /// The person was told that the new master password is easy to guess.
    easy_password_said: bool,
    decoy_password_input: SecretText,
    use_tpm_on_create: bool,
    size_mb_on_create: u32,
    paranoid_kdf: bool,
    secure_entry: bool,
    /// Why the secure desktop failed in this run; then passwords are asked in the window.
    secure_entry_failed: Option<String>,
    want_decoy: bool,
    auth_error: Option<String>,
    suggest_recovery: bool,
    recover_code_1: String,
    recover_code_2: String,
    recover_reseal_tpm: bool,
    recover_status: Option<String>,

    // Lăcătul TPM (v2)
    tpm2_available: bool,
    attempt_guard: AttemptGuard,
    /// Vault opened with recovery codes, waiting for its new authentication.
    recovery_pending: Option<UnlockedVault>,
    recover_use_tpm: bool,
    ceremony: Option<Ceremony>,
    vault_kind: Option<VaultKind>,
    chip_info: Option<DictionaryAttackInfo>,
    show_prepare_dialog: bool,
    prepare_password: SecretText,
    show_migrate_dialog: bool,
    migrate_password: SecretText,
    /// "Parola principală": the password now, the new one, and the new one again.
    mp_current: SecretText,
    mp_new: SecretText,
    mp_confirm: SecretText,
    /// "Copii de rezervă": the copy whose restore waits for "Da, restaurează".
    restore_ask: Option<(PathBuf, String)>,
    /// How many backup copies are kept.
    copies_kept: usize,
    coffee: coffee::Coffee,
    pro_open: bool,
    /// The settings could not be written: said on the next frame, over what the click itself said.
    settings_trouble: Option<String>,
    /// "Date" was missing at the start, so its settings were not read: they are not written over.
    settings_unread: bool,
    /// The version of the open vault noted last (`versions`).
    version_noted: Option<u64>,
    /// What the copies written outside the window report.
    copies_link: (std::sync::mpsc::Sender<Result<(), String>>, std::sync::mpsc::Receiver<Result<(), String>>),
    /// Wakes the window when such work ends.
    wake: Option<egui::Context>,
    migrate_use_tpm: bool,

    // Unlocked session
    vault: Option<UnlockedVault>,
    active_tab: NavTab,
    status_banner: Option<(String, bool)>, // (message, is_error)
    /// The message last shown in the bar and since when: a good-news message goes away after
    /// `banner_time`.
    banner_shown: Option<(String, Instant)>,
    /// The new-group field takes the cursor once, when the form opens.
    focus_new_folder: bool,
    /// An entry waiting for the delete confirmation in the message bar: id and title.
    confirm_delete_entry: Option<(String, String)>,
    last_activity: Instant,
    /// "Alege alt loc" for the folder "Date": what it will do, waiting for its confirmation.
    data_ask: Option<places::Plan>,
    /// The move confirmed, and how many frames are drawn before it starts.
    data_moving: Option<(places::Plan, u8)>,
    /// The X of the entry's box waits for an answer: what holds unsaved changes.
    close_ask: Option<Vec<String>>,
    /// The SHA-256 of the editor's contents when it opened, to know whether they changed.
    draft_start: [u8; 32],
    data_note: Option<(String, bool)>,
    /// The unlock box is drawn with a fresh egui state after each lock and whenever the window
    /// grows: egui keeps a box's last size, and a scroll area inside a window shrinks but never
    /// grows back, so a lock while minimised left the box stuck at its smallest height.
    unlock_box_gen: u64,
    unlock_box_height: f32,
    idle_lock_secs: u64,

    // Clipboard & Auto-clear
    clipboard_seq: Option<u32>,
    clipboard_clear_at: Option<Instant>,
    /// Since when emptying the clipboard has been failing because another program holds it.
    clipboard_busy_since: Option<Instant>,
    /// The person was told that it stays busy.
    clipboard_busy_said: bool,
    clipboard_ttl_secs: u64,

    /// The removable drive the open vault is on.
    vault_drive: Option<u32>,
    /// The key file that opened the vault; one on a removable drive locks it when the drive goes.
    key_in_use: Option<crate::key_file::KeyFile>,
    last_usb_check: Instant,

    // Vault tab state
    search_query: String,
    selected_folder: Option<String>,
    /// The group being renamed in the list, and its new name as typed.
    rename_folder: Option<(String, String)>,
    focus_rename: bool,
    show_new_folder: bool,
    /// A folder waiting for the confirmation of its deletion, with its entry count.
    confirm_delete_folder: Option<(String, usize)>,
    new_folder_name: String,
    selected_id: Option<String>,
    active_secret: Option<VaultEntrySecret>,
    /// The height of the account's box (or the editor) on the last frame: its panel follows it.
    detail_height: f32,
    reveal_password_until: Option<Instant>,
    edit_mode: bool,
    draft_title: String,
    draft_user: String,
    draft_pass: SecretText,
    draft_url: String,
    draft_cat: String,
    draft_notes: Zeroizing<String>,
    draft_reveal: bool,
    /// "Google" when the site is entered with that account; empty: with a password.
    draft_sign_in: String,
    /// The kind of the entry being written, and the values of its own fields, in its order.
    draft_kind: EntryKind,
    draft_fields: Vec<SecretText>,
    /// Fields the entry holds that its kind does not ask for: kept as they are.
    draft_other_fields: Vec<CustomField>,
    /// A hidden field of the shown entry, shown for 5 s: entry, position, until.
    field_reveal: Option<(String, usize, Instant)>,

    // Generator tab state
    gen_length: usize,
    gen_upper: bool,
    gen_lower: bool,
    gen_digits: bool,
    gen_symbols: bool,
    gen_words: usize,
    gen_alias_hint: String,
    gen_output: String,

    gen_mode: GenMode,
    gen_no_lookalikes: bool,
    gen_phrase_extras: bool,
    gen_separator: usize,

    // Import tab
    import_kdbx_path: String,
    import_kdbx_pass: SecretText,
    import_kdbx_keyfile: String,
    import_text_path: String,
    /// Firefox profiles with saved logins, read when the Import tab first shows.
    import_firefox_profiles: Option<Vec<FirefoxProfile>>,
    import_firefox_choice: usize,
    /// Firefox's primary password, typed in the window when the secure desktop is off.
    import_firefox_pass: SecretText,
    import_firefox_ask_in_window: bool,
    /// The importer running in its sandbox on its own thread, so the window keeps drawing and
    /// a second click cannot start the same import again.
    import_job: Option<ImportJob>,
    /// A lock asked from the top bar, done at the start of the next frame: the rest of this
    /// frame still draws the open vault. `true` also closes Umbra (PANIC LOCK).
    lock_request: Option<bool>,
    /// How the accounts table is ordered.
    vault_sort: accounts_table::SortBy,
    vault_sort_desc: bool,
    /// Where the search looks (`accounts_table::IN_*` bits).
    search_in: u8,
    /// Accounts whose notes hold the search, for the search they were found for.
    note_hits: Option<accounts_table::NoteHits>,
    /// The rows of the accounts table, kept until something they come from changes.
    shown: Option<accounts_table::Shown>,
    /// The list shows only the sites entered with this account ("": only the others).
    only_sign_in: Option<String>,

    // Etapa H3: protections whose state is shown in the Security tab.
    session_watcher: Option<umbra_win::SessionWatcher>,
    /// Set by a background thread that has already wiped the keys; the window finishes the lock.
    pending_lock: Arc<Mutex<Option<LockReason>>>,
    idle: Arc<IdleClock>,
    wer_excluded: bool,
    /// Etapa F: each protection's state as last read back from Windows, and when.
    protections: Vec<(bool, &'static str)>,
    protections_at: Option<Instant>,
    /// The Umbra logo: the menu bar's icon and the watermark.
    logo: Option<egui::TextureHandle>,
    /// Toolbar icons, drawn by Assets/make_toolbar_icons.py.
    icons: Vec<(Icon, egui::TextureHandle)>,
    /// The menu whose tools the second row shows.
    menu: MenuGroup,
    /// The vaults last opened here (paths only), newest first.
    recent_vaults: Vec<String>,
    /// "Info", while it is open.
    guide: Option<guide::Guide>,
    /// The import window, and how many times it was opened (it opens in the middle each time).
    show_import: bool,
    import_window_seq: u32,
    /// An export waiting for its confirmation and the password.
    output: Option<OutputJob>,
}

/// The menus of the first row; each shows its tools as icons in the second row.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MenuGroup {
    File,
    /// What is done with the passwords in the vault.
    Passwords,
    /// How the vault itself is kept.
    Security,
}

impl MenuGroup {
    const ALL: [MenuGroup; 3] = [MenuGroup::File, MenuGroup::Passwords, MenuGroup::Security];

    fn name(self) -> &'static str {
        match self {
            MenuGroup::File => t!("Fișier"),
            MenuGroup::Passwords => t!("Parole"),
            MenuGroup::Security => t!("Securitate"),
        }
    }
}

/// What leaves Umbra: an export for KeePass or as CSV.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputKind {
    Kdbx,
    Csv,
}

impl OutputKind {
    fn title(self) -> &'static str {
        match self {
            OutputKind::Kdbx => "Export KeePass (.kdbx)",
            OutputKind::Csv => "Export CSV (Bitwarden)",
        }
    }

    /// Whether the result shows the passwords to whoever opens or reads it.
    fn plain(self) -> bool {
        self != OutputKind::Kdbx
    }

    fn extension(self) -> (&'static str, &'static str) {
        match self {
            OutputKind::Kdbx => (t!("Bază KeePass"), "kdbx"),
            OutputKind::Csv => (t!("Fișier CSV"), "csv"),
        }
    }
}

struct OutputJob {
    kind: OutputKind,
    with_totp: bool,
    /// The master password, when it is typed in the window (secure screen off).
    password: SecretText,
    /// The KeePass file's own password, twice.
    new_password: SecretText,
    new_password_again: SecretText,
    error: Option<String>,
}

/// The toolbar icons.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Icon {
    Vault,
    Recent,
    VaultNew,
    FolderNew,
    FolderDelete,
    EntryNew,
    Import,
    Export,
    Lock,
    Exit,
    Generator,
    Protections,
    MasterKey,
    Chip,
    Backups,
    Settings,
    Info,
}

const ICON_PNGS: [(Icon, &[u8]); 17] = [
    (Icon::Vault, include_bytes!("../../assets/icons/vault.png")),
    (Icon::Recent, include_bytes!("../../assets/icons/recent.png")),
    (Icon::VaultNew, include_bytes!("../../assets/icons/vault_new.png")),
    (Icon::FolderNew, include_bytes!("../../assets/icons/folder_new.png")),
    (Icon::FolderDelete, include_bytes!("../../assets/icons/folder_delete.png")),
    (Icon::EntryNew, include_bytes!("../../assets/icons/entry_new.png")),
    (Icon::Import, include_bytes!("../../assets/icons/import.png")),
    (Icon::Export, include_bytes!("../../assets/icons/export.png")),
    (Icon::Lock, include_bytes!("../../assets/icons/lock.png")),
    (Icon::Exit, include_bytes!("../../assets/icons/exit.png")),
    (Icon::Generator, include_bytes!("../../assets/icons/generator.png")),
    (Icon::Protections, include_bytes!("../../assets/icons/protections.png")),
    (Icon::MasterKey, include_bytes!("../../assets/icons/master_key.png")),
    (Icon::Chip, include_bytes!("../../assets/icons/chip.png")),
    (Icon::Backups, include_bytes!("../../assets/icons/backups.png")),
    (Icon::Settings, include_bytes!("../../assets/icons/settings.png")),
    (Icon::Info, include_bytes!("../../assets/icons/info.png")),
];

fn load_icons(ctx: &egui::Context) -> Vec<(Icon, egui::TextureHandle)> {
    ICON_PNGS
        .iter()
        .enumerate()
        .filter_map(|(i, (icon, png))| {
            let data = eframe::icon_data::from_png_bytes(png).ok()?;
            let image = egui::ColorImage::from_rgba_unmultiplied(
                [data.width as usize, data.height as usize],
                &data.rgba,
            );
            Some((*icon, ctx.load_texture(format!("umbra-icon-{i}"), image, egui::TextureOptions::LINEAR)))
        })
        .collect()
}

/// How long a message that something worked stays in the bar: longer when there is more to read.
fn banner_time(text: &str) -> Duration {
    Duration::from_secs((text.chars().count() as u64 / 12).clamp(6, 20))
}

/// A field that only names a file attached to the element in Pro.
fn is_attachment(field: &CustomField) -> bool {
    field.name.starts_with(ATTACHMENT_FIELD)
}

/// Whether a shown password still waits to be hidden (the card is drawn again until then).
fn revealed_needs_repaint(until: Option<Instant>) -> bool {
    until.is_some_and(|t| Instant::now() < t)
}

/// The colours of `Assets/tema.jpeg`.
const THEME_CYAN: egui::Color32 = egui::Color32::from_rgb(0, 229, 255);
/// Indigo Shroud, lightened to read on the dark background.
const THEME_INDIGO: egui::Color32 = egui::Color32::from_rgb(122, 92, 255);
const THEME_LINE: egui::Color32 = egui::Color32::from_rgb(56, 69, 86);
const THEME_DEEP: egui::Color32 = egui::Color32::from_rgb(13, 17, 23);
/// For what runs out soon (a code in its last seconds).
const THEME_WARN: egui::Color32 = egui::Color32::from_rgb(255, 167, 38);

/// The one look of every box in Umbra (the entry, the forms, the dialogs): Umbra Core
/// background, a thin Stealth Gray edge, round corners.
/// A pencil drawn by Umbra itself (the font has no pencil sign: "✎" showed as a box), lying
/// from the top right to the tip at the bottom left of `rect`.
fn paint_pencil(painter: &egui::Painter, rect: egui::Rect, body: egui::Color32) {
    let s = rect.width().min(rect.height());
    let c = rect.center();
    let tip = c + egui::vec2(-0.40 * s, 0.40 * s);
    let back = c + egui::vec2(0.40 * s, -0.40 * s);
    let along = (back - tip).normalized();
    let across = egui::vec2(-along.y, along.x) * (0.13 * s);
    let len = (back - tip).length();
    let cone = tip + along * (len * 0.28);
    let band = back - along * (len * 0.16);
    let quad = |a: egui::Pos2, b: egui::Pos2| vec![a + across, b + across, b - across, a - across];
    painter.add(egui::Shape::convex_polygon(quad(cone, band), body, egui::Stroke::NONE));
    painter.add(egui::Shape::convex_polygon(
        quad(band, back),
        egui::Color32::from_rgb(90, 50, 250),
        egui::Stroke::NONE,
    ));
    painter.add(egui::Shape::convex_polygon(
        vec![cone + across, tip, cone - across],
        egui::Color32::from_rgb(240, 244, 248),
        egui::Stroke::NONE,
    ));
    let lead = tip + along * (len * 0.10);
    painter.add(egui::Shape::convex_polygon(
        vec![lead + across * 0.36, tip, lead - across * 0.36],
        egui::Color32::from_rgb(13, 17, 23),
        egui::Stroke::NONE,
    ));
}

/// Gives a control drawn by hand its name, for screen readers.
fn named(response: egui::Response, name: &str) -> egui::Response {
    let enabled = response.sense.click;
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, name));
    response
}

/// A field to write in and what it is called, for screen readers: the label next to it is not
/// tied to it.
fn field(ui: &mut egui::Ui, edit: egui::TextEdit<'_>, name: &str) -> egui::Response {
    called(ui.add(edit), name)
}

fn called(response: egui::Response, name: &str) -> egui::Response {
    response.ctx.accesskit_node_builder(response.id, |node| node.set_name(name));
    response
}

/// The X in the top right corner of a box, drawn; it takes no room from the title.
fn close_x(ui: &mut egui::Ui) -> bool {
    let area = ui.available_rect_before_wrap();
    let rect = egui::Rect::from_min_size(egui::pos2(area.right() - 28.0, area.top()), egui::vec2(28.0, 26.0));
    let response = named(ui.interact(rect, ui.id().with("close_box"), egui::Sense::click()), t!("Închide caseta")).on_hover_text(t!("Închide caseta"));
    let look = ui.style().interact(&response);
    if response.hovered() {
        ui.painter().rect_filled(rect, 4.0, egui::Color32::from_rgb(120, 50, 58));
    }
    let (c, stroke) = (rect.center(), egui::Stroke::new(2.0_f32, look.fg_stroke.color));
    ui.painter().line_segment([c + egui::vec2(-5.5, -5.5), c + egui::vec2(5.5, 5.5)], stroke);
    ui.painter().line_segment([c + egui::vec2(5.5, -5.5), c + egui::vec2(-5.5, 5.5)], stroke);
    response.clicked()
}

/// A small button with the drawn pencil on it.
fn pencil_button(ui: &mut egui::Ui) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24.0, 22.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let look = ui.style().interact(&response);
        ui.painter().rect(rect, 4.0, look.weak_bg_fill, look.bg_stroke);
        paint_pencil(ui.painter(), rect.shrink(4.0), THEME_CYAN);
    }
    response
}

/// A wide button whose text has the drawn pencil before it.
fn pencil_text_button(ui: &mut egui::Ui, size: egui::Vec2, text: &str) -> egui::Response {
    let response = ui.add_sized(size, egui::Button::new(format!("     {text}")));
    let font = egui::TextStyle::Button.resolve(ui.style());
    let width = ui.fonts(|f| f.layout_no_wrap(format!("     {text}"), font.clone(), egui::Color32::WHITE).size().x);
    let left = response.rect.center().x - width / 2.0;
    let icon = egui::Rect::from_center_size(egui::pos2(left + 8.0, response.rect.center().y), egui::vec2(16.0, 16.0));
    paint_pencil(ui.painter(), icon, THEME_CYAN);
    response
}

/// The small arrow pointing down at the right end of a button that opens a list.
pub(super) fn paint_list_arrow(ui: &egui::Ui, button: egui::Rect) {
    let c = egui::pos2(button.right() - 13.0, button.center().y + 1.0);
    let color = ui.visuals().text_color();
    ui.painter().add(egui::Shape::convex_polygon(
        vec![c + egui::vec2(-5.0, -3.0), c + egui::vec2(5.0, -3.0), c + egui::vec2(0.0, 3.0)],
        color,
        egui::Stroke::NONE,
    ));
}

fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(egui::Color32::from_rgba_unmultiplied(20, 27, 38, 238))
        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(56, 69, 86)))
        .rounding(10.0)
        .inner_margin(egui::Margin::symmetric(22.0, 18.0))
}

/// egui's dark look with Umbra's boxes: every dialog window has the card's colours, edge,
/// corners and a soft shadow.
fn umbra_visuals() -> egui::Visuals {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = egui::Color32::from_rgb(20, 27, 38);
    visuals.window_stroke = egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(56, 69, 86));
    visuals.window_rounding = egui::Rounding::same(10.0);
    visuals.window_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 8.0),
        blur: 28.0,
        spread: 0.0,
        color: egui::Color32::from_black_alpha(150),
    };
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 4.0),
        blur: 12.0,
        spread: 0.0,
        color: egui::Color32::from_black_alpha(120),
    };
    visuals.menu_rounding = egui::Rounding::same(8.0);
    visuals
}

/// A field's name in a box, in the soft colour of the labels.
fn card_label(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).color(egui::Color32::from_rgb(140, 155, 175)));
}

/// How many recent vaults are remembered.
const RECENT_VAULTS: usize = 5;

/// The logo, cut out of Assets/logo.jpeg by Assets/make_icons.py (transparent PNG, 256 px).
const LOGO_PNG: &[u8] = include_bytes!("../../assets/umbra-256.png");

fn logo_icon() -> Option<egui::IconData> {
    eframe::icon_data::from_png_bytes(LOGO_PNG).ok()
}

fn load_logo(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let icon = logo_icon()?;
    let image = egui::ColorImage::from_rgba_unmultiplied(
        [icon.width as usize, icon.height as usize],
        &icon.rgba,
    );
    Some(ctx.load_texture("umbra-logo", image, egui::TextureOptions::LINEAR))
}

/// Opacity of the watermark (out of 255): about 12% while the window is active, half when not.
const WATERMARK_ALPHA_ACTIVE: u8 = 31;
const WATERMARK_ALPHA_INACTIVE: u8 = 15;

/// Draws the logo, faint and centred, on the panel's background. Called first in a panel, so
/// every button and text drawn after it stays on top. The same for every vault.
fn paint_watermark(ui: &egui::Ui, logo: Option<&egui::TextureHandle>) {
    let Some(logo) = logo else {
        return;
    };
    let area = ui.max_rect();
    let side = area.width().min(area.height()) * 0.7;
    if side < 32.0 {
        return;
    }
    let focused = ui.ctx().input(|i| i.viewport().focused.unwrap_or(true));
    let alpha = if focused {
        WATERMARK_ALPHA_ACTIVE
    } else {
        WATERMARK_ALPHA_INACTIVE
    };
    // A little cool: between the blue lights, plain white looks orange when it is this faint.
    let part = |of: f32| (f32::from(alpha) * of) as u8;
    // The tint is premultiplied: every channel scaled by the alpha. `from_white_alpha`
    // would convert from linear light and give a far brighter logo than the alpha says.
    ui.painter().image(
        logo.id(),
        egui::Rect::from_center_size(area.center(), egui::vec2(side, side)),
        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
        egui::Color32::from_rgba_premultiplied(part(0.65), part(0.88), alpha, alpha),
    );
}

impl UmbraGuiApp {
    /// Switches the workspace, with what each tab needs when it is opened or left.
    fn set_tab(&mut self, tab: NavTab) {
        let prev = self.active_tab;
        self.active_tab = tab;
        if tab == prev {
            return;
        }
        // A screen opened from elsewhere shows its own menu; the list stays under any menu.
        if tab != NavTab::Vault {
            self.menu = Self::menu_of(tab).unwrap_or(self.menu);
        }
        self.restore_ask = None;
        self.security_tab_opened(tab);
    }

    fn set_auth_mode(&mut self, mode: AuthMode) {
        // A new vault is offered a place in "Date"; going back shows the vault used before.
        let exists = umbra_crypto::vault_present(std::path::Path::new(self.vault_path_str.trim()));
        if mode == AuthMode::Create && (self.vault_path_str.trim().is_empty() || exists) {
            self.vault_path_str = places::new_vault_path().to_string_lossy().into_owned();
        } else if self.auth_mode == AuthMode::Create && mode != AuthMode::Create && !exists {
            if let Some(last) = self.recent_vaults.iter().find(|p| umbra_crypto::vault_present(std::path::Path::new(p))) {
                self.vault_path_str = last.clone();
            }
        }
        self.auth_mode = mode;
        self.auth_error = None;
        self.suggest_recovery = false;
    }
}

/// An import whose importer runs in its sandbox on another thread. Only the importer's answer
/// comes back; it is added to the vault on the window's thread.
struct ImportJob {
    handle: std::thread::JoinHandle<Result<umbra_sandbox::protocol::ImportResponse, ImportError>>,
    /// For Firefox: the profile and how many primary passwords were already tried.
    firefox: Option<(FirefoxProfile, u8)>,
}

/// Why a background thread locked the vault.
#[derive(Clone, Copy)]
enum LockReason {
    Session(umbra_win::SessionEvent),
    Idle,
}

/// Inactivity shared with the idle thread, so the idle lock does not depend on the window
/// being drawn (a minimized window may not be).
#[derive(Default)]
struct IdleClock {
    last_input_ms: std::sync::atomic::AtomicU64,
    limit_secs: std::sync::atomic::AtomicU64,
    vault_open: std::sync::atomic::AtomicBool,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl UmbraGuiApp {
    /// Starts the protections that live outside the window: the session watcher, which wipes
    /// every vault key on Win+L, user switch, log-off or sleep; the idle thread, which does the
    /// same after the inactivity limit; and the exclusion from Windows Error Reporting dumps.
    fn start_protections(&mut self, ctx: &egui::Context) {
        self.wake = Some(ctx.clone());
        let pending = Arc::clone(&self.pending_lock);
        let wake = ctx.clone();
        self.session_watcher = umbra_win::start_session_watcher(move |event| {
            umbra_crypto::wipe_all_keys();
            *pending.lock().unwrap_or_else(|e| e.into_inner()) = Some(LockReason::Session(event));
            wake.request_repaint();
        })
        .ok();

        let pending = Arc::clone(&self.pending_lock);
        let idle = Arc::clone(&self.idle);
        let wake = ctx.clone();
        let _ = std::thread::Builder::new().name("umbra-idle-lock".into()).spawn(move || {
            use std::sync::atomic::Ordering::Relaxed;
            loop {
                std::thread::sleep(Duration::from_secs(1));
                if !idle.vault_open.load(Relaxed) {
                    continue;
                }
                let limit_ms = idle.limit_secs.load(Relaxed).saturating_mul(1000);
                if now_ms().saturating_sub(idle.last_input_ms.load(Relaxed)) >= limit_ms {
                    umbra_crypto::wipe_all_keys();
                    idle.vault_open.store(false, Relaxed);
                    *pending.lock().unwrap_or_else(|e| e.into_inner()) = Some(LockReason::Idle);
                    wake.request_repaint();
                }
            }
        });
        self.wer_excluded = umbra_win::exclude_from_error_reporting();
    }

    pub fn new() -> Self {
        let settings = read_ui_settings();
        let default_path = settings
            .vault_path
            .filter(|path| !path.trim().is_empty())
            .unwrap_or_else(|| places::default_vault_path().to_string_lossy().into_owned());
        let missing = places::missing_data();
        let recent = settings.recent_vaults.as_deref().unwrap_or_default();
        let (auth_mode, auth_error) = first_screen(std::path::Path::new(&default_path), recent, missing.as_deref());
        let tpm_available = umbra_win::is_tpm_available();
        let tpm2_available = umbra_win::is_tpm2_available();
        Self {
            hwnd_isize: None,
            anti_capture: true,
            auth_mode,
            vault_path_str: default_path,
            keyfile_path_str: settings.keyfile_path.unwrap_or_default(),
            password_input: SecretText::default(),
            confirm_password_input: SecretText::default(),
            easy_password_said: false,
            decoy_password_input: SecretText::default(),
            use_tpm_on_create: tpm2_available,
            size_mb_on_create: 8,
            paranoid_kdf: settings.paranoid_kdf.unwrap_or(false),
            secure_entry: settings.secure_entry.unwrap_or(true),
            secure_entry_failed: None,
            want_decoy: false,
            auth_error,
            suggest_recovery: false,
            recover_code_1: String::new(),
            recover_code_2: String::new(),
            recover_reseal_tpm: tpm_available,
            recover_status: None,
            tpm2_available,
            attempt_guard: AttemptGuard::default(),
            recovery_pending: None,
            recover_use_tpm: tpm2_available,
            ceremony: None,
            vault_kind: None,
            chip_info: None,
            show_prepare_dialog: false,
            prepare_password: SecretText::default(),
            show_migrate_dialog: false,
            migrate_password: SecretText::default(),
            mp_current: SecretText::default(),
            mp_new: SecretText::default(),
            mp_confirm: SecretText::default(),
            restore_ask: None,
            coffee: coffee::Coffee::new(settings.coffee_shown_at, settings.coffee_pressed),
            pro_open: false,
            copies_kept: settings
                .copies_kept
                .unwrap_or(vault_backup::KEEP)
                .clamp(*vault_backup::KEEP_RANGE.start(), *vault_backup::KEEP_RANGE.end()),
            settings_trouble: None,
            settings_unread: missing.is_some(),
            version_noted: None,
            copies_link: std::sync::mpsc::channel(),
            wake: None,
            migrate_use_tpm: tpm2_available,
            vault: None,
            active_tab: NavTab::Vault,
            status_banner: None,
            banner_shown: None,
            focus_new_folder: false,
            confirm_delete_entry: None,
            last_activity: Instant::now(),
            data_ask: None,
            data_moving: None,
            close_ask: None,
            draft_start: [0; 32],
            data_note: None,
            unlock_box_gen: 0,
            unlock_box_height: 0.0,
            idle_lock_secs: settings.idle_lock_secs.unwrap_or(180).clamp(30, 900),
            clipboard_seq: None,
            clipboard_clear_at: None,
            clipboard_busy_since: None,
            clipboard_busy_said: false,
            clipboard_ttl_secs: settings.clipboard_ttl_secs.unwrap_or(20).clamp(5, 60),
            vault_drive: None,
            key_in_use: None,
            last_usb_check: Instant::now(),
            search_query: String::new(),
            selected_folder: None,
            rename_folder: None,
            focus_rename: false,
            show_new_folder: false,
            confirm_delete_folder: None,
            new_folder_name: String::new(),
            selected_id: None,
            active_secret: None,
            detail_height: 0.0,
            reveal_password_until: None,
            edit_mode: false,
            draft_title: String::new(),
            draft_user: String::new(),
            draft_pass: SecretText::default(),
            draft_url: String::new(),
            draft_cat: "General".into(),
            draft_notes: Zeroizing::new(String::new()),
            draft_reveal: false,
            draft_kind: EntryKind::Login,
            draft_fields: Vec::new(),
            draft_other_fields: Vec::new(),
            draft_sign_in: String::new(),
            field_reveal: None,
            gen_length: 24,
            gen_upper: true,
            gen_lower: true,
            gen_digits: true,
            gen_symbols: true,
            gen_words: 7,
            gen_alias_hint: String::new(),
            gen_output: generate_password(24, true, true, true, true),
            gen_mode: GenMode::Password,
            gen_no_lookalikes: true,
            gen_phrase_extras: true,
            gen_separator: 0,
            import_kdbx_path: String::new(),
            import_kdbx_pass: SecretText::default(),
            import_kdbx_keyfile: String::new(),
            import_text_path: String::new(),
            import_firefox_profiles: None,
            import_firefox_choice: 0,
            import_firefox_pass: SecretText::default(),
            import_firefox_ask_in_window: false,
            import_job: None,
            lock_request: None,
            vault_sort: Default::default(),
            vault_sort_desc: false,
            search_in: accounts_table::IN_ALL,
            note_hits: None,
            shown: None,
            only_sign_in: None,
            session_watcher: None,
            pending_lock: Arc::new(Mutex::new(None)),
            idle: Arc::new(IdleClock::default()),
            wer_excluded: false,
            protections: Vec::new(),
            protections_at: None,
            logo: None,
            icons: Vec::new(),
            menu: MenuGroup::File,
            guide: None,
            recent_vaults: settings.recent_vaults.clone().unwrap_or_default(),
            show_import: false,
            import_window_seq: 0,
            output: None,
        }
    }

    fn apply_capture_protection(&mut self, frame: &eframe::Frame) {
        if self.hwnd_isize.is_none() {
            if let Ok(handle) = frame.window_handle() {
                if let RawWindowHandle::Win32(win32) = handle.as_raw() {
                    let hwnd = win32.hwnd.get();
                    self.hwnd_isize = Some(hwnd);
                    umbra_win::set_exclude_from_capture(hwnd, self.anti_capture);
                }
            }
        }
    }

    fn panic_lock(&mut self) {
        self.note_version();
        self.start_copies();
        self.vault = None;
        self.unlock_box_gen = self.unlock_box_gen.wrapping_add(1);
        // An unfinished code display leaves the set unconfirmed: the next unlock shows a new one.
        self.ceremony = None;
        self.recovery_pending = None;
        self.vault_kind = None;
        self.show_prepare_dialog = false;
        self.show_migrate_dialog = false;
        self.prepare_password.zeroize();
        self.migrate_password.zeroize();
        self.recover_code_1.zeroize();
        self.recover_code_2.zeroize();
        self.selected_id = None;
        self.confirm_delete_folder = None;
        self.rename_folder = None;
        self.confirm_delete_entry = None;
        self.active_secret = None;
        self.reveal_password_until = None;
        self.data_ask = None;
        self.close_ask = None;
        self.key_in_use = None;
        self.vault_drive = None;
        self.field_reveal = None;
        self.draft_other_fields.clear();
        for f in &mut self.draft_fields {
            f.zeroize();
        }
        self.mp_current.zeroize();
        self.mp_new.zeroize();
        self.mp_confirm.zeroize();
        self.restore_ask = None;
        self.note_hits = None;
        self.shown = None;
        self.only_sign_in = None;
        self.password_input.zeroize();
        self.confirm_password_input.zeroize();
        self.decoy_password_input.zeroize();
        self.draft_pass.zeroize();
        self.draft_notes.zeroize();
        self.draft_reveal = false;
        self.import_kdbx_pass.zeroize();
        self.import_firefox_pass.zeroize();
        self.import_firefox_ask_in_window = false;
        // A running import is let go: its answer is dropped unread.
        self.import_job = None;
        self.show_import = false;
        self.guide = None;
        self.output = None;
        self.gen_output.zeroize();
        self.clear_clipboard_now();
        self.edit_mode = false;
        self.status_banner = Some((t!("Seiful a fost blocat; cheile au fost șterse din memorie.").into(), false));
    }

    /// Locks, with the reason.
    fn lock_saying(&mut self, text: &str) {
        self.panic_lock();
        self.status_banner = Some((text.into(), false));
    }

    fn copy_with_autoclear(&mut self, secret: &str, label: &str) {
        match umbra_win::copy_secret_to_clipboard(secret) {
            Ok(seq) => {
                self.clipboard_seq = Some(seq);
                self.clipboard_busy_since = None;
                self.clipboard_busy_said = false;
                self.clipboard_clear_at =
                    Some(Instant::now() + Duration::from_secs(self.clipboard_ttl_secs));
                self.status_banner = Some((
                    tf!(
                        "{label} copiat. Se golește din clipboard în {} s; până atunci, orice program deschis îl poate citi. Nu apare în istoricul Win+V.",
                        self.clipboard_ttl_secs
                    ),
                    false,
                ));
            }
            Err(e) => {
                self.status_banner = Some((tf!("Nu s-a copiat nimic: {e}"), true));
            }
        }
    }

    /// Empties the clipboard at once if it still holds what Umbra copied (lock, exit), trying
    /// for up to a second if another program holds it open. After a lock the window goes on
    /// trying: see `clipboard_tick`.
    fn clear_clipboard_now(&mut self) {
        self.clear_clipboard_with(umbra_win::clear_clipboard_if_unchanged);
    }

    fn clear_clipboard_with(&mut self, clear: impl Fn(u32) -> umbra_win::ClipboardClear) {
        self.clipboard_clear_at = None;
        self.clipboard_busy_since = None;
        self.clipboard_busy_said = false;
        let Some(seq) = self.clipboard_seq else { return };
        for _ in 0..10 {
            if clear(seq) != umbra_win::ClipboardClear::Busy {
                self.clipboard_seq = None;
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        self.clipboard_clear_at = Some(Instant::now());
    }

    /// Empties the clipboard when its time is up. If another program holds it open, tries
    /// again until it can; after 10 seconds it also says so. Messages say only what really
    /// happened.
    fn clipboard_tick(&mut self, ctx: &egui::Context) {
        self.clipboard_tick_with(ctx, umbra_win::clear_clipboard_if_unchanged);
    }

    fn clipboard_tick_with(&mut self, ctx: &egui::Context, clear: impl Fn(u32) -> umbra_win::ClipboardClear) {
        let (Some(deadline), Some(seq)) = (self.clipboard_clear_at, self.clipboard_seq) else {
            return;
        };
        let now = Instant::now();
        if now < deadline {
            ctx.request_repaint_after((deadline - now).min(Duration::from_secs(1)));
            return;
        }
        let message = match clear(seq) {
            umbra_win::ClipboardClear::Cleared => t!("Clipboardul a fost golit."),
            umbra_win::ClipboardClear::ReplacedByOther => {
                t!("Ai copiat altceva între timp, deci clipboardul nu a mai conținut parola; l-am lăsat neatins.")
            }
            umbra_win::ClipboardClear::Busy => {
                let since = *self.clipboard_busy_since.get_or_insert(now);
                let long = now.duration_since(since) >= Duration::from_secs(10);
                if long && !self.clipboard_busy_said {
                    self.clipboard_busy_said = true;
                    self.status_banner = Some((
                        t!("Clipboardul e ținut ocupat de alt program și conține încă ce ai copiat din Umbra. Încerc în continuare să-l golesc; dacă vrei să dispară acum, copiază altceva.").into(),
                        true,
                    ));
                }
                let pause = Duration::from_millis(if long { 1000 } else { 300 });
                self.clipboard_clear_at = Some(now + pause);
                ctx.request_repaint_after(pause);
                return;
            }
        };
        self.clipboard_seq = None;
        self.clipboard_clear_at = None;
        self.clipboard_busy_since = None;
        self.clipboard_busy_said = false;
        self.status_banner = Some((message.to_string(), false));
    }

    fn select_entry(&mut self, id: &str) {
        self.active_secret = None;
        self.close_ask = None;
        self.confirm_delete_entry = None;
        self.reveal_password_until = None;
        self.edit_mode = false;
        self.draft_reveal = false;
        self.draft_pass.zeroize();
        self.draft_notes.zeroize();
        if let Some(ref vault) = self.vault {
            match vault.read_entry(id) {
                Ok(sec) => {
                    self.selected_id = Some(id.to_string());
                    self.active_secret = Some(sec);
                }
                Err(e) => {
                    self.status_banner = Some((tf!("Eroare decriptare element: {e}"), true));
                }
            }
        }
    }

    fn start_new_entry(&mut self) {
        self.selected_id = None;
        self.active_secret = None;
        self.edit_mode = true;
        self.draft_title.clear();
        self.draft_user.clear();
        self.draft_pass.set(&generate_password(20, true, true, true, true));
        self.draft_url.clear();
        self.draft_cat = "General".into();
        self.draft_notes.zeroize();
        self.draft_other_fields.clear();
        self.draft_sign_in.clear();
        self.draft_kind = EntryKind::Login;
        self.set_draft_kind(EntryKind::Login);
        self.close_ask = None;
    }

    fn draft_hash(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        let texts = [
            self.draft_title.as_bytes(),
            self.draft_user.as_bytes(),
            self.draft_pass.as_bytes(),
            self.draft_url.as_bytes(),
            self.draft_cat.as_bytes(),
            self.draft_notes.as_bytes(),
            self.draft_sign_in.as_bytes(),
        ];
        for text in texts.into_iter().chain(self.draft_fields.iter().map(SecretText::as_bytes)) {
            hash.update((text.len() as u64).to_le_bytes());
            hash.update(text);
        }
        hash.finalize().into()
    }

    /// Whether something was typed in the editor. A new element starts with a password made for
    /// it, which alone is no change.
    fn draft_changed(&self) -> bool {
        if self.selected_id.is_some() {
            return self.draft_hash() != self.draft_start;
        }
        [&self.draft_title, &self.draft_user, &self.draft_url].iter().any(|t| !t.trim().is_empty())
            || !self.draft_notes.trim().is_empty()
            || self.draft_fields.iter().any(|f| !f.is_empty())
    }

    /// The box goes, and the table of accounts takes its room again.
    fn hide_box(&mut self) {
        self.edit_mode = false;
        self.close_ask = None;
        self.confirm_delete_entry = None;
        self.reveal_password_until = None;
        self.draft_reveal = false;
        self.draft_pass.zeroize();
        self.draft_notes.zeroize();
        for f in &mut self.draft_fields {
            f.zeroize();
        }
        self.draft_other_fields.clear();
        self.selected_id = None;
        self.active_secret = None;
    }

    /// A new entry of another kind: the fields of the kind, empty; a password only where the
    /// kind has one (a new one for an account, none for a Wi-Fi network: it has its own).
    fn set_draft_kind(&mut self, kind: EntryKind) {
        let before = self.draft_kind;
        self.draft_kind = kind;
        for f in &mut self.draft_fields {
            f.zeroize();
        }
        self.draft_fields = (0..spec(kind).fields.len()).map(|_| SecretText::default()).collect();
        if before != kind {
            match kind {
                EntryKind::Login => self.draft_pass.set(&generate_password(20, true, true, true, true)),
                _ => self.draft_pass.clear(),
            }
        }
    }

    fn start_edit_current(&mut self) {
        if let Some(ref s) = self.active_secret {
            self.edit_mode = true;
            let kind = spec(s.kind);
            self.draft_kind = s.kind;
            for f in &mut self.draft_fields {
                f.zeroize();
            }
            self.draft_fields = kind
                .fields
                .iter()
                .map(|f| {
                    let value = s.custom_fields.iter().find(|c| c.name == f.name);
                    SecretText::from_str(value.map(|c| c.value.expose()).unwrap_or(""))
                })
                .collect();
            self.draft_other_fields = s
                .custom_fields
                .iter()
                .filter(|c| c.name != SIGN_IN_FIELD && !kind.fields.iter().any(|f| f.name == c.name))
                .cloned()
                .collect();
            self.draft_sign_in = s.sign_in().to_owned();
            self.draft_title = s.title.clone();
            self.draft_user = s.username.clone();
            self.draft_pass.set(s.password.expose());
            self.draft_url = s.url.clone();
            self.draft_cat = s.category.clone();
            self.draft_notes.zeroize();
            self.draft_notes.push_str(s.notes.expose());
            self.close_ask = None;
            self.draft_start = self.draft_hash();
        }
    }

    /// Notes the open vault's version when something was saved.
    fn note_version(&mut self) {
        let Some(vault) = &self.vault else { return };
        if self.version_noted != Some(vault.version()) {
            self.version_noted = Some(vault.version());
            crate::versions::saved(vault);
        }
    }

    fn remember_settings(&mut self) {
        let settings = UiSettings {
            vault_path: Some(places::to_stored(&self.vault_path_str)),
            keyfile_path: Some(places::to_stored(&self.keyfile_path_str)),
            paranoid_kdf: Some(self.paranoid_kdf),
            secure_entry: Some(self.secure_entry),
            recent_vaults: Some(self.recent_vaults.iter().map(|p| places::to_stored(p)).collect()),
            idle_lock_secs: Some(self.idle_lock_secs),
            clipboard_ttl_secs: Some(self.clipboard_ttl_secs),
            copies_kept: Some(self.copies_kept),
            language: Some(umbra_lang::code().into()),
            coffee_shown_at: self.coffee.shown_at,
            coffee_pressed: Some(self.coffee.pressed),
        };
        if let Ok(json) = serde_json::to_vec_pretty(&settings) {
            let path = places::settings_path();
            if self.settings_unread && path.exists() {
                return;
            }
            self.settings_unread = false;
            let made = path.parent().map_or(Ok(()), std::fs::create_dir_all);
            if let Err(e) = made.and_then(|()| umbra_crypto::files::replace_file(&path, &json)) {
                self.settings_trouble = Some(tf!("Setările nu au putut fi salvate ({e}): la următoarea pornire vor fi cele dinainte."));
            }
        }
    }

    /// Whether passwords are asked on the secure desktop now.
    fn secure_entry_active(&self) -> bool {
        self.secure_entry && self.secure_entry_failed.is_none()
    }

    /// Asks a password on the secure desktop. Blocks until it is typed, cancelled or times out.
    fn ask_secure(&mut self, title: &str, message: &str, confirm: bool) -> SecureAsk {
        if !self.secure_entry_active() {
            return SecureAsk::UseWindow;
        }
        let request = umbra_win::PromptRequest {
            title: title.to_owned(),
            message: message.to_owned(),
            confirm,
            idle_timeout: Duration::from_secs(120),
        };
        match umbra_win::prompt_on_secure_desktop(&request) {
            Ok(umbra_win::PromptOutcome::Entered(secret)) => {
                match std::str::from_utf8(secret.as_bytes()) {
                    Ok(text) => SecureAsk::Got(SecretText::from_str(text)),
                    Err(_) => SecureAsk::Cancelled,
                }
            }
            Ok(umbra_win::PromptOutcome::Cancelled) => SecureAsk::Cancelled,
            Ok(umbra_win::PromptOutcome::TimedOut) => {
                self.auth_error = Some(t!("Ecranul de parolă s-a închis după 2 minute fără activitate.").into());
                SecureAsk::Cancelled
            }
            Err(e) => {
                self.secure_entry_failed = Some(e.to_string());
                SecureAsk::UseWindow
            }
        }
    }

    /// Puts a password from the secure desktop into `target`; the old buffer is wiped on drop.
    fn take_secret(target: &mut SecretText, secret: SecretText) {
        *target = secret;
    }

    /// Yellow warning shown above ordinary password fields when the secure desktop failed.
    fn secure_entry_warning(&self, ui: &mut egui::Ui) {
        if self.secure_entry {
            if let Some(reason) = &self.secure_entry_failed {
                ui.label(
                    egui::RichText::new(tf!(
                        "Ecranul securizat de parolă nu a putut fi folosit ({reason}). Parola se tastează aici, unde tastele pot fi înregistrate de un program spion."
                    ))
                    .color(egui::Color32::YELLOW),
                );
            }
        }
    }
}

impl Drop for UmbraGuiApp {
    /// Closing Umbra does not leave a copied password on the clipboard.
    fn drop(&mut self) {
        self.clear_clipboard_now();
    }
}

impl eframe::App for UmbraGuiApp {
    /// Ctrl+V, Ctrl+C, Ctrl+X, Ctrl+A… even when the window missed the Ctrl key going down
    /// (then egui would type a plain "v"): Windows is asked whether Ctrl is held.
    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        fix_missed_ctrl(raw_input, umbra_win::ctrl_is_down(), umbra_win::read_clipboard_text);
    }

    /// Closing with the vault open: its copy is started here and finished in `run_gui`, after
    /// the window is gone.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.start_copies();
        self.vault = None;
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.apply_capture_protection(frame);
        self.note_version();
        if let Some(text) = self.settings_trouble.take() {
            self.status_banner = Some((text, true));
        }
        // The window runs maximized: asked on the first frame (the window is visible only then)
        // and again after each password on the secure desktop.

        // Track user input for idle auto-lock
        let has_input = ctx.input(|i| {
            !i.events.is_empty() || i.pointer.any_down() || i.pointer.delta().length_sq() > 0.0
        });
        {
            use std::sync::atomic::Ordering::Relaxed;
            let open = self.vault.is_some() || self.recovery_pending.is_some();
            if has_input || !open {
                self.last_activity = Instant::now();
                self.idle.last_input_ms.store(now_ms(), Relaxed);
            }
            self.idle.limit_secs.store(self.idle_lock_secs, Relaxed);
            self.idle.vault_open.store(open, Relaxed);
        }

        self.copies_poll();
        // Two frames after "Da", so the card already says what is going on.
        if let Some((plan, frames)) = self.data_moving.take() {
            if frames == 0 {
                self.move_data(&plan);
            } else {
                self.data_moving = Some((plan, frames - 1));
            }
            ctx.request_repaint();
        }

        if let Some(close) = self.lock_request.take() {
            self.panic_lock();
            if close {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        // A background thread has already wiped the keys; finish the lock here.
        let reason = self.pending_lock.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(reason) = reason {
            let was_open =
                self.vault.is_some() || self.recovery_pending.is_some() || self.ceremony.is_some();
            if was_open {
                let why = match reason {
                    LockReason::Session(umbra_win::SessionEvent::Locked) => {
                        t!("sesiunea Windows a fost blocată")
                    }
                    LockReason::Session(umbra_win::SessionEvent::UserSwitched) => {
                        t!("s-a schimbat utilizatorul")
                    }
                    LockReason::Session(umbra_win::SessionEvent::LogOff) => {
                        t!("sesiunea Windows se închide")
                    }
                    LockReason::Session(umbra_win::SessionEvent::Suspend) => {
                        t!("calculatorul a intrat în repaus")
                    }
                    LockReason::Idle => t!("inactivitate"),
                };
                self.lock_saying(&tf!("Seif blocat automat ({why}). Cheia a fost ștearsă din memorie."));
            }
        }

        self.clipboard_tick(ctx);
        self.poll_import_job(ctx);

        // Reveal timer expiration
        if let Some(until) = self.reveal_password_until {
            if Instant::now() >= until {
                self.reveal_password_until = None;
            }
        }

        // Idle auto-lock, and the drives with the vault or its key file, while unlocked
        if self.vault.is_some() || self.recovery_pending.is_some() {
            if self.last_activity.elapsed() >= Duration::from_secs(self.idle_lock_secs) {
                self.lock_saying(t!("Seiful s-a blocat după inactivitate."));
            } else if self.vault_drive.is_some() || self.key_in_use.as_ref().is_some_and(|k| k.drive.is_some()) {
                if self.last_usb_check.elapsed() >= Duration::from_secs(1) {
                    self.last_usb_check = Instant::now();
                    let sticks = umbra_win::list_removable_drives();
                    let gone = |serial: u32| !sticks.iter().any(|d| d.volume_serial == serial);
                    if self.key_in_use.as_ref().and_then(|k| k.drive).is_some_and(gone) {
                        self.lock_saying(t!("Stick-ul cu fișierul-cheie a fost scos: seiful s-a blocat."));
                    } else if self.vault_drive.is_some_and(gone) && !self.vault.as_ref().is_some_and(|v| v.path().exists()) {
                        self.lock_saying(t!("Stick-ul pe care e seiful a fost scos: seiful s-a blocat."));
                    }
                }
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        self.render_title_bar(ctx);
        if self.vault.is_none() {
            self.render_auth_ui(ctx);
        } else if self.ceremony.is_some() {
            self.render_ceremony(ctx);
        } else {
            self.render_main_ui(ctx);
        }
        self.coffee_tick(ctx);
        self.window_edges(ctx);
    }
}

impl UmbraGuiApp {
    fn render_auth_ui(&mut self, ctx: &egui::Context) {
        // Before a vault is open: the empty window, the watermark, and the unlock box in the
        // middle, without the application's menus.
        egui::CentralPanel::default().show(ctx, |ui| paint_watermark(ui, self.logo.as_ref()));
        // While minimised the window has almost no height: the box is not drawn then, so it
        // never takes that size.
        let screen_height = ctx.screen_rect().height();
        let minimized = ctx.input(|i| i.viewport().minimized).unwrap_or(false);
        if minimized || screen_height < 320.0 {
            return;
        }
        if screen_height > self.unlock_box_height + 1.0 {
            self.unlock_box_gen = self.unlock_box_gen.wrapping_add(1);
        }
        self.unlock_box_height = screen_height;
        let card = card_frame().stroke(egui::Stroke::new(1.0_f32, title_bar::EDITION_EDGE));
        let max_height = (screen_height - 120.0).max(200.0);
        egui::Window::new(t!("Caseta de deblocare"))
            .id(egui::Id::new(("unlock_box", self.unlock_box_gen)))
            .title_bar(false)
            .resizable(false)
            .collapsible(false)
            .movable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(card)
            .min_width(440.0)
            .max_width(440.0)
            .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, true])
                .max_height(max_height)
                // The box grows with its contents (the fields of a password typed here).
                .min_scrolled_height(max_height)
                .show(ui, |ui| {
                    let title = match self.auth_mode {
                        AuthMode::Unlock => t!("Deblocarea seifului"),
                        AuthMode::Create => t!("Seif nou"),
                        AuthMode::Recover => t!("Recuperare cu codurile"),
                    };
                    ui.label(egui::RichText::new(title).size(18.0).strong());
                    ui.add_space(12.0);

                    let field_width = (ui.available_width() - 86.0).max(120.0);
                    ui.label(t!("Fișierul seifului"));
                    ui.horizontal(|ui| {
                        field(ui, egui::TextEdit::singleline(&mut self.vault_path_str).desired_width(field_width), t!("Fișierul seifului"));
                        if ui.button(t!("Alege…")).clicked() {
                            let picked = if self.auth_mode == AuthMode::Create {
                                let dir = places::data_dir();
                                let _ = std::fs::create_dir_all(&dir);
                                rfd::FileDialog::new().set_directory(dir).set_file_name("umbra_store.dat").save_file()
                            } else {
                                rfd::FileDialog::new().pick_file()
                            };
                            if let Some(p) = picked {
                                self.vault_path_str = p.to_string_lossy().into_owned();
                            }
                        }
                    });

                    if self.auth_mode == AuthMode::Create {
                        ui.label(
                            egui::RichText::new(tf!(
                                "Setările și seifurile noi stau în „{}”. Păstrează o copie a acestui folder și a seifului, dacă îl pui în altă parte.",
                                places::data_dir().display()
                            ))
                            .small()
                            .weak(),
                        );
                    }

                    ui.add_space(4.0);
                    ui.label(t!("Fișier-cheie (opțional)"));
                    ui.horizontal(|ui| {
                        field(ui, egui::TextEdit::singleline(&mut self.keyfile_path_str).desired_width(field_width), t!("Fișier-cheie (opțional)"));
                        if ui.button(t!("Alege…")).clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_file() {
                                self.keyfile_path_str = p.to_string_lossy().into_owned();
                            }
                        }
                    });

                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut self.paranoid_kdf,
                        t!("Derivare avansată a parolei principale"),
                    );
                    if ui
                        .checkbox(
                            &mut self.secure_entry,
                            t!("Parola se tastează pe ecranul securizat (recomandat)"),
                        )
                        .on_hover_text(t!("Ecranul se deschide pe un desktop Windows separat: programele spion care înregistrează tastele sau ecranul pe desktopul obișnuit nu văd parola."))
                        .changed()
                    {
                        self.remember_settings();
                    }
                    self.secure_entry_warning(ui);
                    ui.add_space(8.0);

                    let wide = egui::vec2(ui.available_width(), 36.0);
                    match self.auth_mode {
                        AuthMode::Unlock if self.secure_entry_active() => {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new(t!("🔓 Deblochează seiful")).size(15.0),
                                    )
                                    .min_size(wide),
                                )
                                .clicked()
                            {
                                let message = tf!("Seif: {}", self.vault_path_str.trim());
                                if let SecureAsk::Got(p) =
                                    self.ask_secure(t!("Deblochează seiful"), &message, false)
                                {
                                    Self::take_secret(&mut self.password_input, p);
                                    self.try_unlock();
                                }
                            }
                        }
                        AuthMode::Unlock => {
                            ui.label(t!("Parolă principală:"));
                            let enter_pressed = secret_field(
                                ui,
                                "password_input",
                                &mut self.password_input,
                                ui.available_width(),
                                false,
                                t!("Parolă principală:"),
                            );
                            ui.add_space(10.0);
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new(t!("🔓 Deblochează seiful")).size(15.0),
                                    )
                                    .min_size(wide),
                                )
                                .clicked()
                                || enter_pressed
                            {
                                self.try_unlock();
                            }
                        }
                        AuthMode::Create => {
                            ui.horizontal(|ui| {
                                ui.label(t!("Dimensiunea bazei de date:"));
                                ui.selectable_value(&mut self.size_mb_on_create, 4, "4 MiB");
                                ui.selectable_value(&mut self.size_mb_on_create, 8, "8 MiB");
                                ui.selectable_value(&mut self.size_mb_on_create, 16, "16 MiB");
                            });
                            if self.secure_entry_active() {
                                ui.checkbox(
                                    &mut self.want_decoy,
                                    t!("Adaug și o parolă alternativă (deschide un seif-momeală)"),
                                );
                            } else {
                                ui.label(t!("Parolă principală:"));
                                secret_field(ui, "password_input", &mut self.password_input, 300.0, false, t!("Parolă principală:"));
                                ui.label(t!("Confirmă parola principală:"));
                                secret_field(ui, "confirm_password_input", &mut self.confirm_password_input, 300.0, false, t!("Confirmă parola principală:"));
                                ui.label(t!("Parolă alternativă (opțional):"));
                                secret_field(ui, "decoy_password_input", &mut self.decoy_password_input, 300.0, false, t!("Parolă alternativă (opțional):"));
                            }
                            if self.want_decoy || !self.decoy_password_input.is_empty() {
                                ui.label(
                                    egui::RichText::new(t!("Seiful-momeală ajută doar în fața cuiva care nu cunoaște Umbra: din fișier se poate afla că există și un seif principal, iar parola alternativă se poate ghici și fără cip."))
                                        .small()
                                        .color(egui::Color32::YELLOW),
                                );
                            }

                            ui.add_enabled(
                                self.tpm2_available,
                                egui::Checkbox::new(
                                    &mut self.use_tpm_on_create,
                                    t!("Leagă seiful de cipul TPM 2.0 al acestui calculator"),
                                ),
                            );
                            if !self.tpm2_available {
                                ui.label(
                                    egui::RichText::new(t!("TPM 2.0 indisponibil pe acest PC."))
                                        .small()
                                        .color(egui::Color32::YELLOW),
                                );
                            }
                            ui.label(
                                egui::RichText::new(
                                    t!("După creare primești trei coduri de recuperare, afișate o singură dată. Oricare două deschid seiful dacă uiți parola sau dacă cipul TPM nu mai e disponibil."),
                                )
                                .small()
                                .color(egui::Color32::GRAY),
                            );
                            ui.add_space(8.0);
                            if ui
                                .add(egui::Button::new(t!("Creează seiful și deschide-l")).min_size(wide))
                                .clicked()
                            {
                                self.create_clicked();
                            }
                        }
                        AuthMode::Recover => self.render_recover_form(ui),
                    }

                    if let Some(ref err) = self.auth_error {
                        ui.add_space(8.0);
                        ui.label(egui::RichText::new(err).color(egui::Color32::LIGHT_RED));
                    }
                    if self.suggest_recovery
                        && self.auth_mode == AuthMode::Unlock
                        && ui.button(t!("Deschide cu codurile de recuperare")).clicked()
                    {
                        self.set_auth_mode(AuthMode::Recover);
                    }
                    if let Some((ref msg, is_err)) = self.status_banner {
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new(msg).color(if is_err {
                            egui::Color32::LIGHT_RED
                        } else {
                            THEME_CYAN
                        }));
                    }

                    // The other forms, reached from the box itself: no menu before a vault is open.
                    if self.recovery_pending.is_none() {
                        ui.add_space(14.0);
                        ui.separator();
                        ui.horizontal(|ui| {
                            match self.auth_mode {
                                AuthMode::Unlock => {
                                    if ui.link(t!("Seif nou")).clicked() {
                                        self.set_auth_mode(AuthMode::Create);
                                    }
                                    ui.label("·");
                                    if ui.link(t!("Recuperare cu codurile")).clicked() {
                                        self.set_auth_mode(AuthMode::Recover);
                                    }
                                }
                                AuthMode::Create | AuthMode::Recover => {
                                    if ui.link(t!("« Înapoi la deblocare")).clicked() {
                                        self.set_auth_mode(AuthMode::Unlock);
                                    }
                                }
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let other = if umbra_lang::english() { "Română" } else { "English" };
                                if ui.link(other).clicked() {
                                    self.set_language(!umbra_lang::english());
                                }
                            });
                        });
                    }
                });
        });
    }

    fn try_unlock(&mut self) {
        self.auth_error = None;
        self.vault_path_str = places::from_stored(&self.vault_path_str);
        self.remember_settings();
        let path = PathBuf::from(self.vault_path_str.trim());
        let key = self.find_key(&path);
        let kf = key.as_ref().map(|k| k.path.clone());
        let profile = if self.paranoid_kdf {
            KdfProfile::Paranoid
        } else {
            KdfProfile::Standard
        };

        let no_key = !crate::key_file::fits(&path, kf.as_deref());
        let guard = &mut self.attempt_guard;
        let password = self.password_input.as_bytes();
        let res = umbra_win::awake(|| vault_v2::unlock(&path, password, kf.as_deref(), profile, guard));
        self.password_input.zeroize();
        match res {
            Ok(v) => {
                self.suggest_recovery = false;
                self.key_in_use = key.filter(|_| v.slot() == SlotKind::Hidden);
                self.status_banner = Some((t!("Seiful a fost deblocat.").into(), false));
                let put_back = v.was_put_back();
                self.after_open(v, None);
                if put_back {
                    self.status_banner = Some((t!("Ultima salvare a fost întreruptă. Umbra a refăcut seiful din fișierul rămas lângă el.").into(), false));
                }
            }
            Err(e) => {
                self.suggest_recovery = e.suggests_recovery();
                let hint = no_key && matches!(e, vault_v2::UnlockError::WrongPassword { .. });
                self.auth_error = Some(if hint {
                    tf!("{} Dacă seiful are un fișier-cheie, alege-l mai sus.", e.message())
                } else {
                    e.message()
                });
            }
        }
    }

    /// The key file for the vault at `path`: the one written in the box, or none.
    fn find_key(&self, path: &std::path::Path) -> Option<crate::key_file::KeyFile> {
        let typed = self.keyfile_path_str.trim();
        let typed = (!typed.is_empty()).then(|| PathBuf::from(typed));
        crate::key_file::find(path, typed.as_deref())
    }

    /// The key file of the open vault, or the one written in the box.
    fn keyfile_path(&self) -> Option<PathBuf> {
        if self.vault.is_some() {
            return self.key_in_use.as_ref().map(|k| k.path.clone());
        }
        let trimmed = self.keyfile_path_str.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    }

    fn profile(&self) -> KdfProfile {
        if self.paranoid_kdf {
            KdfProfile::Paranoid
        } else {
            KdfProfile::Standard
        }
    }

    /// Installs an opened vault. `new_codes` is a code set just written (creation, recovery,
    /// migration); without it, a set left unconfirmed earlier is replaced by a new one now.
    fn after_open(&mut self, mut vault: UnlockedVault, new_codes: Option<(PrintableKit, String)>) {
        self.last_activity = Instant::now();
        // Once locked, this vault is the one to unlock, also after it was made or recovered now.
        self.auth_mode = AuthMode::Unlock;
        self.note_recent(vault.path());
        self.vault_drive = crate::key_file::drive_of(vault.path());
        // A vault made or recovered now has the key file written in the box.
        if new_codes.is_some() && self.key_in_use.is_none() {
            self.key_in_use = self.keyfile_path().and_then(|_| self.find_key(vault.path()));
        }
        let key = self.key_in_use.clone().or_else(|| self.find_key(vault.path()));
        self.vault_kind = vault_v2::shown_kind(&vault, key.as_ref().map(|k| k.path.as_path()));
        if let Some(notice) = vault_v2::hardware_notice(&vault) {
            self.status_banner = Some(notice);
        } else if let Some(text) = vault_v2::old_format_notice(&vault) {
            self.status_banner = Some((text, false));
        }
        self.version_noted = Some(vault.version());
        if crate::versions::opened(&vault) {
            let rest = self.status_banner.take().map(|(t, _)| format!(" {t}")).unwrap_or_default();
            let older = t!("Seiful acesta e mai vechi decât cel deschis ultima dată pe acest calculator: îi lipsesc ultimele schimbări. Dacă nu tu ai pus la loc o copie veche, caută seiful nou înainte să lucrezi în el.");
            self.status_banner = Some((format!("{older}{rest}"), true));
        }
        let codes = match new_codes {
            Some(codes) => Some(codes),
            None if vault.is_v2()
                && vault.slot() == SlotKind::Hidden
                && vault.recovery_unconfirmed() =>
            {
                match vault_v2::new_code_set(&mut vault).and_then(PrintableKit::from_kit) {
                    Ok(kit) => Some((
                        kit,
                        t!("Setul de coduri de recuperare afișat ultima dată nu a fost confirmat până la capăt, deci nu poate fi considerat notat. Umbra l-a înlocuit cu un set nou; setul neconfirmat nu mai funcționează.").to_string(),
                    )),
                    Err(e) => {
                        self.status_banner = Some((e, true));
                        None
                    }
                }
            }
            None => None,
        };
        let keep = self.copies_kept;
        match umbra_win::awake(|| vault_backup::auto_if_due(&vault, keep)) {
            Some(Err(e)) | Some(Ok(vault_backup::Made { unreadable: Some(e), .. })) => {
                self.status_banner = Some((e, true));
            }
            _ => {}
        }
        self.vault = Some(vault);
        if let Some((kit, intro)) = codes {
            self.start_ceremony(kit, intro);
        }
    }

    fn start_ceremony(&mut self, kit: PrintableKit, intro: String) {
        // The codes are shown in the ordinary window, so they can be copied and pasted (the
        // secure desktop has no clipboard); keep them out of screenshots and screen recordings.
        self.anti_capture = true;
        if let Some(hwnd) = self.hwnd_isize {
            umbra_win::set_exclude_from_capture(hwnd, true);
        }
        self.ceremony = Some(Ceremony::new(kit, intro));
    }

    /// What to say about a new master password that is easy to guess. Said once: typed again, it
    /// is kept.
    pub(super) fn easy_to_guess(&mut self, password: &str) -> Option<String> {
        let bits = f64::from(umbra_crypto::estimate_password_entropy_bits(password));
        let easy = crate::tools::audit::Strength::of(bits) <= crate::tools::audit::Strength::Fair;
        self.easy_password_said = easy && !self.easy_password_said;
        self.easy_password_said.then(|| {
            t!("Parola aleasă e ușor de ghicit, iar ea apără tot seiful. Alege una mai lungă, de exemplu patru cuvinte la întâmplare. Dacă o vrei totuși pe aceasta, scrie-o încă o dată.").into()
        })
    }

    /// "Create": with the secure desktop on, asks the master password (twice) and the optional
    /// alternative password there, then creates the vault.
    fn create_clicked(&mut self) {
        if !self.secure_entry_active() {
            self.try_create();
            return;
        }
        let message = tf!(
            "Seif nou: {}\nAlege parola principală. O vei tasta la fiecare deschidere.",
            self.vault_path_str.trim()
        );
        let main = match self.ask_secure(t!("Parola principală a seifului nou"), &message, true) {
            SecureAsk::Got(p) => p,
            SecureAsk::Cancelled => return,
            SecureAsk::UseWindow => return, // the next frame shows the ordinary fields
        };
        let decoy = if self.want_decoy {
            match self.ask_secure(
                t!("Parola alternativă"),
                t!("Parola alternativă deschide un seif-momeală, separat de cel adevărat. Trebuie să fie diferită de parola principală.\nMomeala ajută doar în fața cuiva care nu cunoaște Umbra."),
                true,
            ) {
                SecureAsk::Got(p) => Some(p),
                _ => return, // `main` is wiped on drop
            }
        } else {
            None
        };
        if decoy.as_ref() == Some(&main) {
            self.auth_error = Some(t!("Parola alternativă trebuie să fie diferită de parola principală.").into());
            return;
        }
        Self::take_secret(&mut self.password_input, main);
        self.confirm_password_input.set(self.password_input.as_str());
        if let Some(d) = decoy {
            Self::take_secret(&mut self.decoy_password_input, d);
        } else {
            self.decoy_password_input.zeroize();
        }
        self.try_create();
    }

    fn try_create(&mut self) {
        self.auth_error = None;
        self.vault_path_str = places::from_stored(&self.vault_path_str);
        if self.password_input.is_empty() {
            self.auth_error = Some(t!("Parola principală nu poate fi goală.").into());
            return;
        }
        if self.password_input != self.confirm_password_input {
            self.auth_error = Some(t!("Parolele nu coincid.").into());
            return;
        }
        let password = zeroize::Zeroizing::new(self.password_input.as_str().to_owned());
        if self.decoy_password_input != self.password_input {
            if let Some(why) = self.easy_to_guess(&password) {
                self.auth_error = Some(why);
                self.password_input.zeroize();
                self.confirm_password_input.zeroize();
                self.decoy_password_input.zeroize();
                return;
            }
        }
        let decoy = if self.decoy_password_input.is_empty() {
            None
        } else {
            if self.decoy_password_input == self.password_input {
                self.auth_error = Some(t!("Parola alternativă trebuie să fie diferită de parola principală.").into());
                return;
            }
            Some(self.decoy_password_input.as_bytes())
        };
        let path = PathBuf::from(self.vault_path_str.trim());
        let kf = self.keyfile_path();
        let total_blocks = (self.size_mb_on_create * 1024 * 1024) / 4096;
        let profile = self.profile();

        let res = vault_v2::create_vault_v2(vault_v2::CreateV2Params {
            path: &path,
            total_blocks,
            password: self.password_input.as_bytes(),
            keyfile: kf.as_deref(),
            decoy_password: decoy,
            use_tpm: self.use_tpm_on_create && self.tpm2_available,
            profile,
        })
        .and_then(PrintableKit::from_kit);
        self.remember_settings();
        match res {
            Ok(kit) => {
                // Open the new vault immediately so first-time users land in the password manager.
                let opened = vault_v2::unlock(
                    &path,
                    self.password_input.as_bytes(),
                    kf.as_deref(),
                    profile,
                    &mut self.attempt_guard,
                );
                self.password_input.zeroize();
                self.confirm_password_input.zeroize();
                self.decoy_password_input.zeroize();
                match opened {
                    Ok(vault) => {
                        self.active_tab = NavTab::Vault;
                        self.status_banner = Some((
                            t!("Seiful a fost creat si este gata de utilizare.").into(),
                            false,
                        ));
                        self.after_open(
                            vault,
                            Some((
                                kit,
                                t!("Seiful a fost creat. Notează acum cele trei coduri de recuperare: oricare două deschid seiful dacă uiți parola, dacă cipul TPM e șters sau dacă schimbi calculatorul.").into(),
                            )),
                        );
                    }
                    Err(e) => {
                        self.auth_error = Some(tf!(
                            "Seiful a fost creat, dar nu s-a putut deschide: {e}"
                        ))
                    }
                }
            }
            Err(e) => {
                self.password_input.zeroize();
                self.confirm_password_input.zeroize();
                self.decoy_password_input.zeroize();
                self.auth_error = Some(tf!("Eroare creare seif: {e}"));
            }
        }
    }

    fn render_recover_form(&mut self, ui: &mut egui::Ui) {
        if self.recovery_pending.is_some() {
            ui.label(
                egui::RichText::new(t!("Codurile au deschis seiful."))
                    .strong()
                    .color(THEME_CYAN),
            );
            ui.label(t!("Alege parola principală (poate fi aceeași sau una nouă). Umbra sigilează un secret nou în cipul acestui calculator și îți arată un set nou de coduri: cele două tastate acum se consideră expuse."));
            let secure = self.secure_entry_active();
            if !secure {
                ui.label(t!("Parolă principală:"));
                secret_field(ui, "password_input", &mut self.password_input, 300.0, false, t!("Parolă principală:"));
                ui.label(t!("Confirmă parola:"));
                secret_field(ui, "confirm_password_input", &mut self.confirm_password_input, 300.0, false, t!("Confirmă parola principală:"));
            }
            ui.add_enabled(
                self.tpm2_available,
                egui::Checkbox::new(
                    &mut self.recover_use_tpm,
                    t!("Leagă seiful de cipul TPM 2.0 al acestui calculator"),
                ),
            );
            ui.horizontal(|ui| {
                let label = if secure { t!("Alege parola și salvează") } else { t!("Salvează noua autentificare") };
                if ui.button(label).clicked() {
                    if secure {
                        match self.ask_secure(
                            t!("Parola principală după recuperare"),
                            t!("Poate fi aceeași parolă sau una nouă."),
                            true,
                        ) {
                            SecureAsk::Got(p) => {
                                Self::take_secret(&mut self.password_input, p);
                                self.confirm_password_input.set(self.password_input.as_str());
                                self.finish_v2_recovery();
                            }
                            SecureAsk::Cancelled | SecureAsk::UseWindow => {}
                        }
                    } else {
                        self.finish_v2_recovery();
                    }
                }
                if ui.button(t!("Renunță")).clicked() {
                    self.recovery_pending = None;
                    self.password_input.zeroize();
                    self.confirm_password_input.zeroize();
                }
            });
            return;
        }

        ui.label(t!("Lipește (Ctrl+V) oricare două dintre cele trei coduri de recuperare, câte unul în fiecare câmp, în orice ordine:"));
        let width = ui.available_width();
        for (code, name) in [
            (&mut self.recover_code_1, t!("Primul cod (întreg)")),
            (&mut self.recover_code_2, t!("Al doilea cod (întreg, altul decât primul)")),
        ] {
            field(ui, egui::TextEdit::singleline(code).hint_text(name).desired_width(width), name);
        }
        let v1 = vault_v2::is_v1_code(&self.recover_code_1);
        if v1 {
            ui.label(t!("Coduri vechi (seif v1): este necesară și parola principală."));
            if !self.secure_entry_active() {
                secret_field(ui, "password_input", &mut self.password_input, 300.0, false, t!("Parolă principală:"));
            }
            ui.checkbox(
                &mut self.recover_reseal_tpm,
                t!("Resigilează secretul pe cipul TPM 2.0 al acestui calculator"),
            );
        }
        if ui.button(t!("Deschide cu codurile")).clicked() {
            if v1 && self.secure_entry_active() {
                if let SecureAsk::Got(p) = self.ask_secure(
                    t!("Parola principală (seif v1)"),
                    t!("Codurile vechi deschid seiful doar împreună cu parola principală."),
                    false,
                ) {
                    Self::take_secret(&mut self.password_input, p);
                    self.try_recover();
                }
            } else if v1 {
                self.try_recover();
            } else {
                self.try_recover_v2();
            }
        }
        if let Some(ref st) = self.recover_status {
            ui.label(st);
        }
    }

    fn try_recover_v2(&mut self) {
        self.auth_error = None;
        self.vault_path_str = places::from_stored(&self.vault_path_str);
        self.remember_settings();
        let path = PathBuf::from(self.vault_path_str.trim());
        let res = vault_v2::open_by_recovery(
            &path,
            &[self.recover_code_1.as_str(), self.recover_code_2.as_str()],
        );
        match res {
            Ok(vault) => {
                self.recover_code_1.zeroize();
                self.recover_code_2.zeroize();
                self.recovery_pending = Some(vault);
                // "The vault was locked" is no longer true; an error still is.
                self.status_banner = self.status_banner.take().filter(|(_, bad)| *bad);
                self.last_activity = Instant::now();
            }
            Err(e) => self.auth_error = Some(e),
        }
    }

    fn finish_v2_recovery(&mut self) {
        self.auth_error = None;
        if self.password_input.is_empty() {
            self.auth_error = Some(t!("Parola principală nu poate fi goală.").into());
            return;
        }
        if self.password_input != self.confirm_password_input {
            self.auth_error = Some(t!("Parolele nu coincid.").into());
            return;
        }
        let password = zeroize::Zeroizing::new(self.password_input.as_str().to_owned());
        if let Some(why) = self.easy_to_guess(&password) {
            self.auth_error = Some(why);
            self.password_input.zeroize();
            self.confirm_password_input.zeroize();
            return;
        }
        let Some(mut vault) = self.recovery_pending.take() else {
            return;
        };
        let kf = self.keyfile_path();
        let res = vault_v2::finish_recovery(
            &mut vault,
            self.password_input.as_bytes(),
            kf.as_deref(),
            self.profile(),
            self.recover_use_tpm && self.tpm2_available,
        )
        .and_then(PrintableKit::from_kit);
        self.password_input.zeroize();
        self.confirm_password_input.zeroize();
        match res {
            Ok(kit) => {
                self.auth_mode = AuthMode::Unlock;
                self.status_banner = Some((t!("Recuperare încheiată: parola și legarea de cip sunt noi.").into(), false));
                self.after_open(
                    vault,
                    Some((
                        kit,
                        t!("Recuperarea s-a încheiat. Cele două coduri tastate se consideră expuse, deci tot setul vechi a fost înlocuit și nu mai funcționează. Notează setul nou.").into(),
                    )),
                );
            }
            Err(e) => {
                self.auth_error = Some(e);
                self.recovery_pending = Some(vault);
            }
        }
    }

    fn try_recover(&mut self) {
        self.auth_error = None;
        self.vault_path_str = places::from_stored(&self.vault_path_str);
        let path = PathBuf::from(self.vault_path_str.trim());
        let codes = vec![
            self.recover_code_1.trim().to_string(),
            self.recover_code_2.trim().to_string(),
        ];
        match recover_tpm_secret_from_codes(&codes) {
            Ok(secret) => {
                let kf = if self.keyfile_path_str.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(self.keyfile_path_str.trim()))
                };
                let profile = if self.paranoid_kdf {
                    KdfProfile::Paranoid
                } else {
                    KdfProfile::Standard
                };
                let res = unlock_vault(
                    &path,
                    self.password_input.as_bytes(),
                    kf.as_deref(),
                    profile,
                    Some(&*secret),
                );
                self.password_input.zeroize();
                match res {
                    Ok(v) => {
                        if self.recover_reseal_tpm {
                            if let Err(e) = reseal_recovered_tpm_binding(&path, &v, &secret) {
                                self.auth_error = Some(e);
                                return;
                            }
                        }
                        self.key_in_use = self.find_key(&path);
                        self.vault = Some(v);
                        self.last_activity = Instant::now();
                        self.recover_status = Some(if self.recover_reseal_tpm {
                            t!("Recuperare verificată și companionul TPM a fost refăcut.").into()
                        } else {
                            t!("Recuperare verificată.").into()
                        });
                    }
                    Err(e) => {
                        self.auth_error = Some(tf!(
                            "Codurile au fost reconstruite, dar baza de date nu s-a deschis: {e}. Verifică parola principală și fișierul-cheie folosit la creare."
                        ))
                    }
                }
            }
            Err(e) => self.auth_error = Some(tf!("Eroare Shamir: {e}")),
        }
    }

    fn render_main_ui(&mut self, ctx: &egui::Context) {
        // Two rows, as in a usual Windows application: the menus, then the chosen menu's tools.
        // The window title says "Umbra Vault"; nothing here tells which password opened the vault.
        let mut go_to: Option<NavTab> = None;
        egui::TopBottomPanel::top("menu_bar")
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(egui::Margin::symmetric(8.0, 4.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    for group in MenuGroup::ALL {
                        if ui
                            .selectable_label(self.menu == group, egui::RichText::new(group.name()).size(14.0))
                            .clicked()
                        {
                            self.menu = group;
                        }
                    }
                });
            });
        egui::TopBottomPanel::top("tools_row")
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(egui::Margin::symmetric(8.0, 5.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 3.0;
                    match self.menu {
                    MenuGroup::File => self.file_tools(ui, &mut go_to),
                    MenuGroup::Passwords => self.password_tools(ui, &mut go_to),
                    MenuGroup::Security => self.security_tools(ui, &mut go_to),
                    }
                });
            });

        // Status bar at the bottom: the protections, the auto-lock, the pending clipboard wipe.
        egui::TopBottomPanel::bottom("status_line").show(ctx, |ui| {
            ui.horizontal(|ui| {
                self.refresh_protections();
                let on = self.protections.iter().filter(|(ok, _)| *ok).count();
                let total = self.protections.len();
                let (text, color) = if on == total {
                    (tf!("🛡 Protecții {on}/{total}"), THEME_CYAN)
                } else {
                    (tf!("⚠ Protecții {on}/{total}"), egui::Color32::YELLOW)
                };
                if ui
                    .add(egui::Button::new(egui::RichText::new(text).color(color)).frame(false))
                    .on_hover_text(t!("Deschide starea protecțiilor"))
                    .clicked()
                {
                    go_to = Some(NavTab::Security);
                }
                ui.separator();
                let rem_idle = self
                    .idle_lock_secs
                    .saturating_sub(self.last_activity.elapsed().as_secs());
                ui.label(tf!("⏱ Blocare automată în {rem_idle} s"));

                if self.vault.as_ref().unwrap().update_window_started().is_some() {
                    ui.separator();
                    ui.label(
                        egui::RichText::new(t!("⚠ Pregătire pentru actualizare activă"))
                            .strong()
                            .color(egui::Color32::YELLOW),
                    )
                    .on_hover_text(
                        vault_v2::update_window_status(self.vault.as_ref().unwrap())
                            .unwrap_or_default(),
                    );
                }

                if let Some(deadline) = self.clipboard_clear_at {
                    let rem_cb = deadline.saturating_duration_since(Instant::now()).as_secs();
                    ui.separator();
                    ui.label(
                        egui::RichText::new(tf!("📋 Se golește clipboardul în {rem_cb} s"))
                            .color(egui::Color32::YELLOW),
                    );
                }
            });
        });
        if let Some(tab) = go_to {
            self.set_tab(tab);
        }
        if self.active_tab != NavTab::Vault
            && !self.edit_mode
            && !self.show_import
            && self.output.is_none()
            && self.guide.is_none()
            && ctx.memory(|m| m.focused().is_none())
            && ctx.input(|i| i.key_pressed(egui::Key::Escape))
        {
            self.set_tab(NavTab::Vault);
        }

        // One bar under the tools, for the messages and for the short dialogs (new group,
        // delete group). A message that something worked goes away by itself after a few
        // seconds; an error stays until it is closed or replaced. A dialog takes the bar while
        // it is open, with an error under it when there is one.
        if let Some((msg, is_err)) = &self.status_banner {
            let fresh = !matches!(&self.banner_shown, Some((shown, _)) if shown == msg);
            if fresh {
                self.banner_shown = Some((msg.clone(), Instant::now()));
            }
            if !is_err {
                let age = self.banner_shown.as_ref().map(|(_, t)| t.elapsed()).unwrap_or_default();
                let stays = banner_time(msg);
                if age >= stays {
                    self.status_banner = None;
                } else {
                    ctx.request_repaint_after(stays - age);
                }
            }
        }
        let dialog = self.confirm_delete_folder.is_some() || self.show_new_folder;
        if dialog {
            // A box like the others, with a little room around it.
            let frame = card_frame().inner_margin(egui::Margin::symmetric(16.0, 10.0));
            egui::TopBottomPanel::top("message_bar")
                .show_separator_line(false)
                .frame(frame.outer_margin(egui::Margin::symmetric(8.0, 5.0)))
                .show(ctx, |ui| {
                    self.render_bar_dialog(ui);
                    if let Some((msg, true)) = &self.status_banner {
                        ui.colored_label(egui::Color32::from_rgb(255, 140, 140), msg);
                    }
                });
        } else if let Some((msg, is_err)) = self.status_banner.clone() {
            // The message floats low in the middle of the window, over everything, in a box
            // that stands out: cyan edge for news, red for an error.
            let (fill, edge, text) = if is_err {
                (egui::Color32::from_rgb(120, 26, 26), egui::Color32::from_rgb(255, 110, 110), egui::Color32::WHITE)
            } else {
                (egui::Color32::from_rgb(10, 40, 52), THEME_CYAN, egui::Color32::WHITE)
            };
            egui::Area::new(egui::Id::new("message_toast"))
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::CENTER_BOTTOM, egui::vec2(0.0, -48.0))
                .show(ctx, |ui| {
                    egui::Frame::none()
                        .fill(fill)
                        .stroke(egui::Stroke::new(2.0_f32, edge))
                        .rounding(10.0)
                        .shadow(egui::epaint::Shadow {
                            offset: egui::vec2(0.0, 6.0),
                            blur: 24.0,
                            spread: 0.0,
                            color: egui::Color32::from_black_alpha(160),
                        })
                        .inner_margin(egui::Margin::symmetric(20.0, 14.0))
                        .show(ui, |ui| {
                            ui.set_max_width((ctx.screen_rect().width() - 120.0).clamp(240.0, 760.0));
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::Label::new(egui::RichText::new(&msg).size(17.0).color(text).strong())
                                        .wrap(),
                                );
                                ui.add_space(10.0);
                                // An X drawn with lines (the font has no such sign).
                                let (rect, resp) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::click());
                                let resp = named(resp, t!("Închide mesajul")).on_hover_text(t!("Închide mesajul")).on_hover_cursor(egui::CursorIcon::PointingHand);
                                let c = rect.center();
                                let r = 6.0;
                                let stroke = egui::Stroke::new(2.0_f32, if resp.hovered() { edge } else { text });
                                ui.painter().line_segment([c + egui::vec2(-r, -r), c + egui::vec2(r, r)], stroke);
                                ui.painter().line_segment([c + egui::vec2(-r, r), c + egui::vec2(r, -r)], stroke);
                                if resp.clicked() {
                                    self.status_banner = None;
                                }
                            });
                        });
                });
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            paint_watermark(ui, self.logo.as_ref());
            let title = match self.active_tab {
                NavTab::Vault => None,
                NavTab::Generator => Some(t!("Generator")),
                NavTab::Security => Some(t!("Protecții")),
                NavTab::MasterPassword => Some(t!("Parola principală")),
                NavTab::Chip => Some(t!("Cip și recuperare")),
                NavTab::Backups => Some(t!("Copii de rezervă")),
                NavTab::Settings => Some(t!("Setări")),
            };
            if let Some(title) = title {
                if self.tool_header(ui, title) {
                    self.set_tab(NavTab::Vault);
                    return;
                }
            }
            match self.active_tab {
                NavTab::Vault => self.render_vault_tab(ui),
                NavTab::Generator => self.render_generator_tab(ui),
                NavTab::Security => self.render_protections_tab(ui),
                NavTab::MasterPassword => self.render_master_password_tab(ui),
                NavTab::Chip => self.render_chip_tab(ui),
                NavTab::Backups => self.render_backups_tab(ui),
                NavTab::Settings => self.render_settings_tab(ui),
            }
        });

        if self.show_import {
            let mut open = true;
            // A new id at each opening, so it opens again in the middle of the window.
            egui::Window::new("Import")
                .id(egui::Id::new(("import_window", self.import_window_seq)))
                .title_bar(false)
                .pivot(egui::Align2::CENTER_CENTER)
                .default_pos(ctx.screen_rect().center())
                .default_size([680.0, 560.0])
                .show(ctx, |ui| {
                    open = !close_x(ui);
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.render_import_tab(ui));
                });
            if !open {
                self.show_import = false;
            }
        }
        self.render_output_dialog(ctx);
        self.guide_window(ctx);
    }

    /// The dialog that holds the message bar: delete an entry or a group, or name a new group.
    fn render_bar_dialog(&mut self, ui: &mut egui::Ui) {
        if let Some((folder, count)) = self.confirm_delete_folder.clone() {
            ui.horizontal(|ui| {
                ui.colored_label(
                    egui::Color32::from_rgb(255, 140, 140),
                    match count {
                        0 => tf!("Ștergi dosarul „{folder}”? E gol.", folder = show(&folder)),
                        1 => tf!("Ștergi dosarul „{folder}” și elementul din el? Nu se poate anula.", folder = show(&folder)),
                        n => tf!("Ștergi dosarul „{folder}” și cele {n} elemente din el? Nu se poate anula.", folder = show(&folder)),
                    },
                );
                if ui.button(t!("Șterge definitiv")).clicked() {
                    self.confirm_delete_folder = None;
                    if let Some(vault) = self.vault.as_mut() {
                        let result = vault.delete_folder(&folder);
                        self.status_banner = Some(match result {
                            Ok(0) => (tf!("Dosarul „{folder}” a fost șters.", folder = show(&folder)), false),
                            Ok(n) => (tf!("Dosarul „{folder}” a fost șters, cu {n} elemente.", folder = show(&folder)), false),
                            Err(e) => (tf!("Dosarul nu a putut fi șters: {e}"), true),
                        });
                        self.selected_folder = None;
                        self.selected_id = None;
                        self.active_secret = None;
                        self.edit_mode = false;
                    }
                }
                if ui.button(t!("Anulează")).clicked() {
                    self.confirm_delete_folder = None;
                }
            });
            return;
        }
        if self.show_new_folder {
            ui.horizontal(|ui| {
                ui.label(t!("Dosar nou:"));
                let edit = egui::TextEdit::singleline(&mut self.new_folder_name).hint_text(t!("ex. Bănci, Serviciu, Personal"));
                let field = field(ui, edit.desired_width(240.0), t!("Dosar nou:"));
                if std::mem::take(&mut self.focus_new_folder) {
                    field.request_focus();
                }
                let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.button(t!("Creează")).clicked() || enter {
                    let name = self.new_folder_name.trim().to_owned();
                    match self.vault.as_mut().map(|v| v.create_folder(&name)) {
                        Some(Ok(())) => {
                            self.selected_folder = Some(name.clone());
                            self.selected_id = None;
                            self.active_secret = None;
                            if self.edit_mode {
                                self.draft_cat = name;
                            }
                            self.new_folder_name.clear();
                            self.show_new_folder = false;
                            self.status_banner = Some((t!("Dosarul a fost creat.").into(), false));
                        }
                        Some(Err(e)) => self.status_banner = Some((e.to_string(), true)),
                        None => {}
                    }
                }
                if ui.button(t!("Anulează")).clicked() {
                    self.new_folder_name.clear();
                    self.show_new_folder = false;
                    self.status_banner = None;
                }
            });
        }
    }

    fn render_ceremony(&mut self, ctx: &egui::Context) {
        let mut finished = false;
        let mut copy: Option<Zeroizing<String>> = None;
        egui::CentralPanel::default().show(ctx, |ui| {
            paint_watermark(ui, self.logo.as_ref());
            let Some(c) = self.ceremony.as_mut() else {
                return;
            };
            let total = c.kit.codes.len();
            let current = c.current;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.add_space(30.0);
                tools_views::centred(ui, 720.0, |ui| {
                    card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(egui::RichText::new(t!("Coduri de recuperare")).size(24.0).strong());
                        ui.add_space(4.0);
                        ui.label(egui::RichText::new(c.intro.as_str()).size(15.0));
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(t!("Oricare două coduri deschid seiful fără parolă, pe orice calculator. Păstrează-le departe de seif, de exemplu pe un stick USB sau pe hârtie. După acest pas, codurile nu se mai pot afișa."))
                                .size(14.5)
                                .color(THEME_WARN),
                        );
                        ui.add_space(16.0);

                        // Where we are: a dot per code, done ones filled.
                        ui.horizontal(|ui| {
                            for i in 0..total {
                                let (rect, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
                                let color = if i <= current { THEME_CYAN } else { THEME_LINE };
                                if i < current {
                                    ui.painter().circle_filled(rect.center(), 8.0, color);
                                } else {
                                    ui.painter().circle_stroke(rect.center(), 8.0, egui::Stroke::new(2.5_f32, color));
                                }
                            }
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new(tf!("Codul {} din {total}", c.kit.codes[current].0))
                                    .size(20.0)
                                    .strong(),
                            );
                        });
                        ui.add_space(12.0);

                        if !c.confirming {
                            let line = c.kit.code_line(current);
                            egui::Frame::none()
                                .fill(THEME_DEEP)
                                .stroke(egui::Stroke::new(1.0_f32, THEME_CYAN))
                                .rounding(8.0)
                                .inner_margin(egui::Margin::symmetric(16.0, 14.0))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    // Shown in groups, to read it; copied in one piece.
                                    let grouped: Zeroizing<String> = Zeroizing::new(
                                        c.kit.codes[current].1.iter().map(|g| g.as_str()).collect::<Vec<_>>().join("  "),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(grouped.as_str()).monospace().size(22.0).color(egui::Color32::WHITE),
                                        )
                                        .wrap(),
                                    );
                                });
                            ui.add_space(10.0);
                            ui.label(egui::RichText::new(t!("1. Apasă „Copiază codul” și lipește-l (Ctrl+V) unde îl păstrezi, de exemplu într-un fișier Notepad pe un stick.")).size(15.0));
                            ui.label(egui::RichText::new(t!("2. Apasă „Am salvat codul”: îl vei lipi înapoi aici, ca dovadă.")).size(15.0));
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                if ui
                                    .add(egui::Button::new(egui::RichText::new(t!("📋  Copiază codul")).size(16.0).strong()).rounding(10.0).min_size(egui::vec2(220.0, 42.0)))
                                    .clicked()
                                {
                                    copy = Some(line.clone());
                                }
                                if ui
                                    .add(
                                        egui::Button::new(egui::RichText::new(t!("Am salvat codul")).size(16.0).strong().color(THEME_DEEP))
                                            .fill(THEME_CYAN)
                                            .rounding(10.0)
                                            .min_size(egui::vec2(220.0, 42.0)),
                                    )
                                    .clicked()
                                {
                                    c.confirming = true;
                                    c.error = None;
                                }
                            });
                        } else {
                            ui.label(egui::RichText::new(t!("Lipește aici codul din locul unde l-ai păstrat (Ctrl+V):")).size(15.0));
                            ui.add_space(6.0);
                            let edit = egui::TextEdit::singleline(&mut c.input).hint_text(t!("Lipește codul aici")).font(egui::FontId::monospace(18.0));
                            let width = ui.available_width();
                            field(ui, edit.desired_width(width), t!("Lipește codul aici"));
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                let last = current + 1 >= total;
                                let label = if last { t!("Verifică și termină") } else { t!("Verifică") };
                                if ui
                                    .add(
                                        egui::Button::new(egui::RichText::new(label).size(16.0).strong().color(THEME_DEEP))
                                            .fill(THEME_CYAN)
                                            .rounding(10.0)
                                            .min_size(egui::vec2(220.0, 42.0)),
                                    )
                                    .clicked()
                                {
                                    let ok = normalize_code(&c.input).as_str() == c.kit.code_line(current).as_str();
                                    c.input.zeroize();
                                    if ok {
                                        c.error = None;
                                        c.confirming = false;
                                        if current + 1 < total {
                                            c.current += 1;
                                        } else {
                                            finished = true;
                                        }
                                    } else {
                                        c.error = Some(t!("Codul lipit nu este cel afișat. Verifică ce ai salvat; poți afișa din nou codul.").into());
                                    }
                                }
                                if ui
                                    .add(egui::Button::new(egui::RichText::new(t!("« Arată din nou codul")).size(16.0)).rounding(10.0).min_size(egui::vec2(220.0, 42.0)))
                                    .clicked()
                                {
                                    c.input.zeroize();
                                    c.confirming = false;
                                    c.error = None;
                                }
                            });
                        }
                        if let Some(ref e) = c.error {
                            ui.add_space(8.0);
                            ui.label(egui::RichText::new(e).size(15.0).color(egui::Color32::from_rgb(255, 92, 92)));
                        }
                    });
                });
            });
        });

        if let Some(code) = copy {
            self.copy_with_autoclear(&code, t!("Codul de recuperare"));
        }
        if finished {
            self.ceremony = None;
            if let Some(vault) = self.vault.as_mut() {
                self.status_banner = Some(match vault.confirm_recovery_codes() {
                    Ok(()) => (t!("Codurile de recuperare au fost confirmate.").into(), false),
                    Err(e) => (
                        tf!("Confirmarea codurilor nu a putut fi scrisă ({e}); la următoarea deblocare se va afișa un set nou."),
                        true,
                    ),
                });
            }
        }
    }

    fn try_prepare_for_update(&mut self) {
        let kf = self.keyfile_path();
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let res =
            vault_v2::prepare_for_update(vault, self.prepare_password.as_bytes(), kf.as_deref());
        self.prepare_password.zeroize();
        self.status_banner = Some(match res {
            Ok(()) => {
                self.show_prepare_dialog = false;
                (t!("Pregătirea pentru actualizare e activă. Fă acum actualizarea de BIOS sau Secure Boot și repornește; la prima deblocare după actualizare, Umbra leagă seiful de noua stare. Pregătirea se încheie singură după folosire, după o repornire fără schimbări sau după 7 zile.").into(), false)
            }
            Err(e) => (e, true),
        });
    }

    fn try_migrate(&mut self) {
        let Some(path) = self.vault.as_ref().map(|v| v.path().to_path_buf()) else {
            return;
        };
        let kf = self.keyfile_path();
        let profile = self.profile();
        let res = vault_v2::migrate_vault(
            &path,
            self.migrate_password.as_bytes(),
            kf.as_deref(),
            profile,
            self.migrate_use_tpm && self.tpm2_available,
        )
        .and_then(|(kit, backup)| PrintableKit::from_kit(kit).map(|k| (k, backup)));
        let (kit, backup) = match res {
            Ok(done) => done,
            Err(e) => {
                self.migrate_password.zeroize();
                self.status_banner = Some((e, true));
                return;
            }
        };
        // The open v1 vault is stale now: reopen the migrated file.
        self.vault = None;
        self.selected_id = None;
        self.active_secret = None;
        self.edit_mode = false;
        self.show_migrate_dialog = false;
        let reopened = vault_v2::unlock(
            &path,
            self.migrate_password.as_bytes(),
            kf.as_deref(),
            profile,
            &mut self.attempt_guard,
        );
        self.migrate_password.zeroize();
        match reopened {
            Ok(vault) => {
                self.status_banner = Some((
                    tf!(
                        "Seiful a fost migrat la formatul nou. Copia v1 a rămas la {} până o ștergi din fila Securitate.",
                        backup.display()
                    ),
                    false,
                ));
                self.after_open(
                    vault,
                    Some((
                        kit,
                        t!("Seiful a fost migrat la formatul nou (v2). Vechile coduri de recuperare nu mai sunt valabile pentru el; notează setul nou.").into(),
                    )),
                );
            }
            Err(e) => {
                self.auth_error = Some(tf!(
                    "Migrarea a reușit, dar redeschiderea nu: {e}. Deblochează din nou; codurile de recuperare se vor afișa atunci."
                ));
            }
        }
    }

    /// The group being renamed, as a field in its place in the list: Enter saves, Esc gives up.
    fn rename_folder_row(&mut self, ui: &mut egui::Ui) {
        let Some((old, name)) = self.rename_folder.as_mut() else { return };
        let field = field(ui, egui::TextEdit::singleline(name).char_limit(96).desired_width(f32::INFINITY), t!("Dosar"));
        if std::mem::take(&mut self.focus_rename) {
            field.request_focus();
        }
        let (enter, esc) = ui.input(|i| (i.key_pressed(egui::Key::Enter), i.key_pressed(egui::Key::Escape)));
        let mut save = field.lost_focus() && enter;
        let mut cancel = field.lost_focus() && esc;
        ui.horizontal(|ui| {
            save |= ui.button(t!("Salvează")).clicked();
            cancel |= ui.button(t!("Renunță")).clicked();
        });
        let (old, new) = (old.clone(), name.trim().to_owned());
        if cancel || (save && (new == old || new == show(&old))) {
            self.rename_folder = None;
        } else if save {
            self.rename_folder_now(&old, &new);
        }
    }

    fn rename_folder_now(&mut self, old: &str, new: &str) {
        let Some(vault) = self.vault.as_mut() else { return };
        let taken = |f: &String| !f.eq_ignore_ascii_case(old) && f.to_lowercase() == new.to_lowercase();
        if new.is_empty() {
            self.status_banner = Some((t!("Scrie un nume pentru dosar.").into(), true));
            return;
        }
        if vault.folder_names().iter().any(taken) {
            self.status_banner = Some((tf!("Există deja un dosar „{new}”."), true));
            return;
        }
        match vault.rename_folder(old, new) {
            Ok(_) => {
                self.rename_folder = None;
                let same = |f: &str| f.trim().eq_ignore_ascii_case(old.trim());
                if self.selected_folder.as_deref().is_some_and(same) {
                    self.selected_folder = Some(new.to_owned());
                }
                // What is on the screen follows, or saving it would bring the old name back.
                if same(&self.draft_cat) {
                    self.draft_cat = new.to_owned();
                }
                if let Some(secret) = self.active_secret.as_mut().filter(|s| same(&s.category)) {
                    secret.category = new.to_owned();
                }
                self.status_banner = Some((tf!("Dosarul „{old}” se numește acum „{new}”.", old = show(old)), false));
            }
            Err(e) => self.status_banner = Some((tf!("Dosarul nu a putut fi redenumit: {e}"), true)),
        }
    }

    /// Ctrl+B copies the user of the chosen element, Ctrl+C its password. Not while something is
    /// typed, nor when text is marked with the mouse: that text is what Ctrl+C means then.
    fn copy_keys(&mut self, ctx: &egui::Context) {
        if self.edit_mode || self.close_ask.is_some() || ctx.wants_keyboard_input() {
            return;
        }
        let Some(secret) = self.active_secret.clone() else {
            return;
        };
        let kind = crate::entry_kind::spec(secret.kind);
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::B)) {
            if secret.username.is_empty() {
                self.status_banner = Some((t!("Elementul nu are utilizator.").into(), true));
            } else {
                self.copy_with_autoclear(&secret.username, kind.user.unwrap_or(t!("Utilizatorul")));
            }
        }
        if egui::text_selection::LabelSelectionState::load(ctx).has_selection() {
            return;
        }
        let copy = ctx.input_mut(|i| {
            let before = i.events.len();
            i.events.retain(|e| !matches!(e, egui::Event::Copy));
            i.events.len() != before
        });
        if copy {
            if secret.password.is_empty() {
                self.status_banner = Some((t!("Elementul nu are parolă.").into(), true));
            } else {
                self.copy_with_autoclear(secret.password.expose(), t!("Parola"));
            }
        }
    }

    fn render_vault_tab(&mut self, ui: &mut egui::Ui) {
        self.copy_keys(ui.ctx());
        let folders = self
            .vault
            .as_ref()
            .map(UnlockedVault::folder_names)
            .unwrap_or_default();
        ui.separator();

        // The groups on the left; the accounts as a wide table; the chosen account's box below.
        let lists = egui::Frame::none().inner_margin(egui::Margin::symmetric(6.0, 4.0));
        let full = ui.available_width();
        egui::SidePanel::left("vault_groups")
            .frame(lists)
            .resizable(true)
            .default_width((full * 0.16).max(180.0))
            .width_range(150.0..=full * 0.35)
            .show_inside(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("vault_folders").show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong(t!("Dosare"));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let folder = self.selected_folder.clone();
                            let tip = match &folder {
                                Some(name) => tf!("Șterge dosarul „{name}” cu elementele din el", name = show(name)),
                                None => t!("Alege întâi un dosar din listă").to_owned(),
                            };
                            if self.small_icon_button(ui, Icon::FolderDelete, &tip, folder.is_some()).clicked() {
                                self.ask_delete_folder();
                            }
                            if self
                                .small_icon_button(ui, Icon::FolderNew, t!("Dosar nou"), true)
                                .clicked()
                            {
                                self.ask_new_folder();
                            }
                        });
                    });
                    let total = self.vault.as_ref().unwrap().entries().len();
                    let all_selected = self.selected_folder.is_none();
                    if ui
                        .selectable_label(all_selected, tf!("Toate elementele ({total})"))
                        .clicked()
                    {
                        self.selected_folder = None;
                        self.selected_id = None;
                        self.active_secret = None;
                    }
                    for folder in &folders {
                        let count = self
                            .vault
                            .as_ref()
                            .unwrap()
                            .entries()
                            .iter()
                            .filter(|entry| entry.category.eq_ignore_ascii_case(folder))
                            .count();
                        if self.rename_folder.as_ref().is_some_and(|(old, _)| old == folder) {
                            self.rename_folder_row(ui);
                            continue;
                        }
                        let selected = self.selected_folder.as_deref() == Some(folder.as_str());
                        let mut rename = false;
                        ui.horizontal(|ui| {
                            let row = ui
                                .selectable_label(selected, format!("📁 {} ({count})", show(folder)))
                                .on_hover_text(t!("Clic dreapta: redenumește dosarul"));
                            if row.clicked() {
                                self.selected_folder = Some(folder.clone());
                                self.selected_id = None;
                                self.active_secret = None;
                            }
                            row.context_menu(|ui| {
                                if ui.button(t!("Redenumește dosarul")).clicked() {
                                    rename = true;
                                    ui.close_menu();
                                }
                            });
                            if selected && named(pencil_button(ui), t!("Redenumește dosarul")).on_hover_text(t!("Redenumește dosarul")).clicked() {
                                rename = true;
                            }
                        });
                        if rename {
                            self.rename_folder = Some((folder.clone(), show(folder).to_owned()));
                            self.focus_rename = true;
                        }
                    }
                });
            });
        let detail = self.edit_mode || self.active_secret.is_some();
        egui::CentralPanel::default()
            .frame(egui::Frame::none().inner_margin(egui::Margin::symmetric(10.0, 4.0)))
            .show_inside(ui, |ui| {
                if detail {
                    let editing = self.edit_mode;
                    // As tall as the box (measured on the last frame), at most 80% of the room;
                    // the table gets the rest. A taller box scrolls.
                    let height = ui.available_height();
                    let want = if self.detail_height > 0.0 { self.detail_height + 14.0 } else { 420.0 };
                    let panel_height = want.clamp(200.0, (height * 0.8).max(220.0));
                    let mut content = 0.0;
                    egui::TopBottomPanel::bottom("vault_detail")
                        .resizable(false)
                        .exact_height(panel_height)
                        .frame(egui::Frame::none().inner_margin(egui::Margin { left: 0.0, right: 0.0, top: 8.0, bottom: 4.0 }))
                        .show_inside(ui, |ui| {
                            if editing {
                                content = self.render_entry_editor(ui, 760.0);
                                return;
                            }
                            content = egui::ScrollArea::vertical()
                                .id_salt("vault_detail")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    tools_views::centred(ui, 760.0, |ui| {
                                        if let Some(sec) = self.active_secret.clone() {
                                            self.render_entry_card(ui, &sec, &folders);
                                        }
                                    });
                                })
                                .content_size
                                .y;
                        });
                    if (content - self.detail_height).abs() > 0.5 {
                        self.detail_height = content;
                        ui.ctx().request_repaint();
                    }
                }
                self.accounts_table(ui);
            });
    }

    /// The chosen account, as a card: the name in the middle on top, then one row per field
    /// (name, value, its buttons, all aligned), then the actions on the whole entry.
    fn render_entry_card(&mut self, ui: &mut egui::Ui, sec: &VaultEntrySecret, folders: &[String]) {
        const BUTTON: egui::Vec2 = egui::vec2(96.0, 26.0);
        // The same grid for every element: a fixed column for the names, the values, then the
        // buttons, with room for two of them even where there is one, so "Copiază" always
        // stands on the same vertical.
        const LABEL_W: f32 = 120.0;
        const BUTTONS_W: f32 = 2.0 * BUTTON.x + 8.0;
        let label = card_label;
        let mut move_to: Option<String> = None;
        let mut delete_now = false;
        let mut close_now = false;
        let boxed = card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width().min(640.0));
            close_now = close_x(ui);
            ui.vertical_centered(|ui| {
                ui.label(egui::RichText::new(&sec.title).size(22.0).strong());
                let group = if sec.category.trim().is_empty() { t!("Fără dosar") } else { show(&sec.category) };
                let line = match sec.kind {
                    EntryKind::Login => tf!("Dosar: {group}"),
                    _ => tf!("{}  ·  Dosar: {group}", spec(sec.kind).name),
                };
                ui.label(egui::RichText::new(line).weak());
            });
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);

            let revealed = self
                .reveal_password_until
                .map(|t| Instant::now() < t)
                .unwrap_or(false);
            let value_width = (ui.available_width() - LABEL_W - BUTTONS_W - 2.0 * 14.0).max(140.0);
            egui::Grid::new("entry_card")
                .num_columns(3)
                .spacing([14.0, 10.0])
                .min_col_width(LABEL_W)
                .show(ui, |ui| {
                    let kind = spec(sec.kind);
                    let sign_in = sec.sign_in();
                    if !sign_in.is_empty() {
                        label(ui, show(SIGN_IN_FIELD));
                        ui.add_sized(
                            [value_width, 22.0],
                            egui::Label::new(egui::RichText::new(sign_in).strong().color(THEME_CYAN)).truncate(),
                        );
                        ui.allocate_space(egui::vec2(BUTTONS_W, 0.0));
                        ui.end_row();
                    }
                    if let Some(user) = kind.user.filter(|_| kind.web || !sec.username.is_empty()) {
                        let user = if sign_in.is_empty() { user } else { t!("Adresa de mail") };
                        label(ui, user);
                        ui.add_sized([value_width, 22.0], egui::Label::new(&sec.username).truncate());
                        ui.horizontal(|ui| {
                            ui.set_min_width(BUTTONS_W);
                            if ui.add_sized(BUTTON, egui::Button::new(t!("Copiază"))).on_hover_text(t!("Sau Ctrl+B")).clicked() {
                                self.copy_with_autoclear(&sec.username, user);
                            }
                        });
                        ui.end_row();
                    }

                    let password_label = kind.password.filter(|_| (kind.web && sign_in.is_empty()) || !sec.password.is_empty());
                    if let Some(password_label) = password_label {
                    label(ui, password_label);
                    let shown = if revealed { sec.password.expose() } else { "••••••••••••" };
                    ui.add_sized(
                        [value_width, 22.0],
                        egui::Label::new(egui::RichText::new(shown).monospace()).truncate(),
                    );
                    ui.horizontal(|ui| {
                        ui.set_min_width(BUTTONS_W);
                        if ui.add_sized(BUTTON, egui::Button::new(t!("Copiază"))).on_hover_text(t!("Sau Ctrl+C")).clicked() {
                            self.copy_with_autoclear(sec.password.expose(), t!("Parola"));
                        }
                        let text = if revealed { t!("Ascunde") } else { t!("Arată 5 s") };
                        if ui.add_sized(BUTTON, egui::Button::new(text)).clicked() {
                            self.reveal_password_until = if revealed {
                                None
                            } else {
                                Some(Instant::now() + Duration::from_secs(5))
                            };
                        }
                    });
                    ui.end_row();
                    }

                    // The fields of a card, a document or a network.
                    for (i, field) in shown_fields(sec) {
                        if is_attachment(field) || field.name == SIGN_IN_FIELD {
                            continue;
                        }
                        let shown_now = !field.is_secret
                            || self
                                .field_reveal
                                .as_ref()
                                .is_some_and(|(id, j, t)| *id == sec.id && *j == i && Instant::now() < *t);
                        label(ui, show(&field.name));
                        let text = if shown_now { field.value.expose() } else { "••••••••" };
                        ui.add_sized(
                            [value_width, 22.0],
                            egui::Label::new(egui::RichText::new(text).monospace()).truncate(),
                        );
                        ui.horizontal(|ui| {
                            ui.set_min_width(BUTTONS_W);
                            if ui.add_sized(BUTTON, egui::Button::new(t!("Copiază"))).clicked() {
                                self.copy_with_autoclear(field.value.expose(), show(&field.name));
                            }
                            if field.is_secret {
                                let text = if shown_now { t!("Ascunde") } else { t!("Arată 5 s") };
                                if ui.add_sized(BUTTON, egui::Button::new(text)).clicked() {
                                    self.field_reveal = if shown_now {
                                        None
                                    } else {
                                        Some((sec.id.clone(), i, Instant::now() + Duration::from_secs(5)))
                                    };
                                }
                            }
                        });
                        ui.end_row();
                    }

                    if !sec.url.trim().is_empty() {
                        label(ui, t!("Adresă"));
                        let web = umbra_win::web_address(&sec.url).is_some();
                        if web {
                            ui.add_sized([value_width, 22.0], egui::Label::new(
                                egui::RichText::new(&sec.url).color(ui.visuals().hyperlink_color),
                            ).truncate());
                        } else {
                            // Not a web page: shown as text, never opened.
                            ui.add_sized([value_width, 22.0], egui::Label::new(&sec.url).truncate())
                                .on_hover_text(t!("Nu e o adresă web (http sau https), deci nu se deschide."));
                        }
                        ui.horizontal(|ui| {
                            ui.set_min_width(BUTTONS_W);
                            if ui.add_sized(BUTTON, egui::Button::new(t!("Copiază"))).clicked() {
                                self.copy_with_autoclear(&sec.url, t!("Adresa"));
                            }
                            if web
                                && ui
                                    .add_sized(BUTTON, egui::Button::new(t!("Deschide")))
                                    .on_hover_text(t!("Deschide pagina în browserul implicit"))
                                    .clicked()
                            {
                                if let Err(e) = umbra_win::open_in_browser(&sec.url) {
                                    self.status_banner =
                                        Some((tf!("Pagina nu s-a putut deschide: {e}"), true));
                                }
                            }
                        });
                        ui.end_row();
                    }

                    label(ui, t!("Dosar"));
                    let current = sec.category.trim();
                    egui::ComboBox::from_id_salt("entry_move_group")
                        .width(value_width.min(260.0))
                        .selected_text(if current.is_empty() { t!("Fără dosar") } else { show(current) })
                        .show_ui(ui, |ui| {
                            for folder in folders {
                                if ui
                                    .selectable_label(folder.eq_ignore_ascii_case(current), show(folder))
                                    .clicked()
                                    && !folder.eq_ignore_ascii_case(current)
                                {
                                    move_to = Some(folder.clone());
                                }
                            }
                        })
                        .response
                        .on_hover_text(t!("Mută elementul în alt dosar"));
                    ui.allocate_space(egui::vec2(BUTTONS_W, 0.0));
                    ui.end_row();
                });

            if !sec.notes.is_empty() {
                ui.add_space(10.0);
                label(ui, spec(sec.kind).notes);
                egui::Frame::none()
                    .fill(egui::Color32::from_rgba_unmultiplied(13, 17, 23, 200))
                    .rounding(6.0)
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(egui::Label::new(sec.notes.expose()).wrap());
                    });
            }

            // What Free does not open is named, so nobody thinks it is lost.
            let in_pro = [
                (sec.totp.is_some(), t!("Are cod 2FA. Se vede în Pro.")),
                (sec.custom_fields.iter().any(is_attachment), t!("Are fișiere atașate. Se deschid în Pro.")),
                (sec.kind == EntryKind::File, t!("Fișierul criptat se deschide în Pro.")),
            ];
            for (_, text) in in_pro.iter().filter(|(has, _)| *has) {
                ui.add_space(8.0);
                label(ui, text);
            }

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(6.0);
            // "Șterge intrarea" asks here, in place of the buttons, where the eye already is.
            let asking = self.confirm_delete_entry.as_ref().is_some_and(|(id, _)| *id == sec.id);
            if asking {
                ui.label(
                    egui::RichText::new(tf!(
                        "Ștergi elementul „{}”? Locul lui din seif se suprascrie; nu se poate anula.{}",
                        sec.title,
                        if sec.custom_fields.iter().any(is_attachment) {
                            t!(" Fișierele atașate lui rămân în folderul „Atașamente Umbra”.")
                        } else if sec.kind == EntryKind::File {
                            t!(" Parola fișierului criptat se șterge odată cu el.")
                        } else {
                            ""
                        }
                    ))
                    .color(egui::Color32::from_rgb(255, 140, 140)),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let wide = egui::vec2(160.0, 30.0);
                    if ui
                        .add_sized(
                            wide,
                            egui::Button::new(egui::RichText::new(t!("Da, șterge definitiv")).color(egui::Color32::WHITE))
                                .fill(egui::Color32::from_rgb(170, 40, 40)),
                        )
                        .clicked()
                    {
                        delete_now = true;
                    }
                    if ui.add_sized(wide, egui::Button::new(t!("Renunță"))).clicked() {
                        self.confirm_delete_entry = None;
                    }
                });
            } else {
            ui.horizontal(|ui| {
                let wide = egui::vec2(140.0, 30.0);
                if pencil_text_button(ui, wide, t!("Editează")).clicked() {
                    self.start_edit_current();
                }
                // Away from "Editează", at the other end of the row, in a quiet warning red.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let delete = egui::Button::new(
                        egui::RichText::new(t!("Șterge elementul")).color(egui::Color32::from_rgb(255, 150, 150)),
                    )
                    .fill(egui::Color32::from_rgb(52, 22, 28))
                    .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(120, 50, 58)));
                    if ui.add_sized(wide, delete).clicked() {
                        self.show_new_folder = false;
                        self.confirm_delete_folder = None;
                        self.confirm_delete_entry = Some((sec.id.clone(), sec.title.clone()));
                    }
                });
            });
            }
        });
        if self.close_ask.is_some() {
            self.render_close_ask(ui, boxed.response.rect);
            return;
        }

        if close_now {
            self.close_box();
            return;
        }
        if delete_now {
            self.delete_entry_now(&sec.id, &sec.title);
            return;
        }

        if let Some(folder) = move_to {
            self.move_entry_to(&sec.id, &folder);
        }
        if self.field_reveal.as_ref().is_some_and(|(_, _, t)| Instant::now() < *t) {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
        if revealed_needs_repaint(self.reveal_password_until) {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
    }

    /// Deletes an entry after "Da, șterge definitiv" in its box.
    fn delete_entry_now(&mut self, id: &str, title: &str) {
        self.confirm_delete_entry = None;
        let Some(v) = self.vault.as_mut() else { return };
        self.status_banner = Some(match v.delete_entry(id) {
            Ok(_) => {
                self.selected_id = None;
                self.active_secret = None;
                (tf!("Elementul „{title}” a fost șters."), false)
            }
            Err(e) => (tf!("Elementul nu a putut fi șters: {e}"), true),
        });
    }

    /// Moves an entry to another group (only its group changes).
    fn move_entry_to(&mut self, id: &str, folder: &str) {
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let result = vault.read_entry(id).and_then(|mut entry| {
            entry.category = folder.to_owned();
            entry.updated_at = Utc::now().timestamp();
            vault.upsert_entry(entry)
        });
        self.status_banner = Some(match result {
            Ok(()) => (tf!("Elementul a fost mutat în dosarul „{folder}”.", folder = show(folder)), false),
            Err(e) => (tf!("Elementul nu a putut fi mutat: {e}"), true),
        });
        let id = id.to_owned();
        self.select_entry(&id);
    }

    /// "Intrare nouă" and "Editează": the same card as the entry, with the fields aligned.
    ///
    /// The fields scroll; "Salvează" and "Anulează" stay under them, always in sight. Returns the
    /// height the whole form would like.
    fn render_entry_editor(&mut self, ui: &mut egui::Ui, width: f32) -> f32 {
        /// The row with "Salvează" and "Anulează", under the box.
        const ACTIONS: f32 = 46.0;
        let room = (ui.available_height() - ACTIONS).max(64.0);
        let mut close_now = false;
        let content = egui::ScrollArea::vertical()
            .id_salt("entry_editor")
            .max_height(room)
            .auto_shrink([false, true])
            .show(ui, |ui| tools_views::centred(ui, width, |ui| close_now = self.entry_editor_box(ui)))
            .content_size
            .y;
        let (mut save, mut cancel) = (false, false);
        tools_views::centred(ui, width, |ui| {
            ui.add_space(8.0);
            // While Umbra asks about unsaved changes, its own buttons answer.
            ui.add_enabled_ui(self.close_ask.is_none(), |ui| {
                ui.horizontal(|ui| {
                    let wide = egui::vec2(140.0, 30.0);
                    save = ui.add_sized(wide, egui::Button::new(t!("✔ Salvează"))).clicked();
                    cancel = ui.add_sized(wide, egui::Button::new(t!("Anulează"))).clicked();
                });
            });
        });
        if self.close_ask.is_some() {
            return content + ACTIONS;
        }
        if close_now {
            self.close_box();
        } else if save {
            self.save_draft(ui.ctx());
        } else if cancel {
            self.close_editor(ui.ctx());
        }
        content + ACTIONS
    }

    /// The box with the fields. True when its X was pressed.
    fn entry_editor_box(&mut self, ui: &mut egui::Ui) -> bool {
        const BUTTON: egui::Vec2 = egui::vec2(96.0, 26.0);
        let mut folders = self
            .vault
            .as_ref()
            .map(UnlockedVault::folder_names)
            .unwrap_or_default();
        if !self.draft_cat.trim().is_empty()
            && !folders
                .iter()
                .any(|folder| folder.eq_ignore_ascii_case(&self.draft_cat))
        {
            folders.push(self.draft_cat.clone());
        }
        let mut close_now = false;
        let boxed = card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width().min(640.0));
            let kind = spec(self.draft_kind);
            let editing = self.selected_id.is_some();
            close_now = close_x(ui);
            ui.vertical_centered(|ui| {
                let title = if editing {
                    tf!("Editează: {}", kind.name.to_lowercase())
                } else {
                    t!("Element nou").to_string()
                };
                ui.label(egui::RichText::new(title).size(22.0).strong());
            });
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);

            let field_width = (ui.available_width() - 110.0 - BUTTON.x - 40.0).max(160.0);
            let mut new_kind = None;
            egui::Grid::new("entry_editor")
                .num_columns(3)
                .spacing([14.0, 10.0])
                .min_col_width(80.0)
                .show(ui, |ui| {
                    if !editing {
                        card_label(ui, t!("Tip"));
                        egui::ComboBox::from_id_salt("entry_kind")
                            .width(field_width.min(260.0))
                            .selected_text(kind.name)
                            .show_ui(ui, |ui| {
                                for k in kinds().iter().filter(|k| matches!(k.kind, EntryKind::Login | EntryKind::Note)) {
                                    if ui.selectable_label(k.kind == self.draft_kind, k.name).clicked() {
                                        new_kind = Some(k.kind);
                                    }
                                }
                            });
                        ui.label("");
                        ui.end_row();
                    }

                    card_label(ui, t!("Titlu"));
                    field(ui, egui::TextEdit::singleline(&mut self.draft_title).desired_width(field_width), t!("Titlu"));
                    ui.label("");
                    ui.end_row();

                    if kind.web && !self.draft_sign_in.is_empty() {
                        card_label(ui, show(SIGN_IN_FIELD));
                        ui.label(egui::RichText::new(&self.draft_sign_in).strong().color(THEME_CYAN));
                        ui.label("");
                        ui.end_row();
                    }
                    let with_account = kind.web && !self.draft_sign_in.is_empty();

                    if let Some(user) = kind.user {
                        let name = if with_account { t!("Adresa de mail") } else { user };
                        card_label(ui, name);
                        field(ui, egui::TextEdit::singleline(&mut self.draft_user).desired_width(field_width), name);
                        if with_account {
                            ui.label("");
                        } else if kind.web
                            && ui
                                .add_sized(BUTTON, egui::Button::new("Alias"))
                                .on_hover_text(t!("Un nume de utilizator nou, întâmplător"))
                                .clicked()
                        {
                            self.draft_user = generate_alias(&self.draft_title);
                        } else if !kind.web {
                            ui.label("");
                        }
                        ui.end_row();
                    }

                    if let Some(password) = kind.password.filter(|_| !with_account) {
                        card_label(ui, password);
                        secret_field(ui, "draft_pass", &mut self.draft_pass, field_width, self.draft_reveal, password);
                        ui.horizontal(|ui| {
                            if ui.add_sized(BUTTON, egui::Button::new(t!("Generează"))).clicked() {
                                self.draft_pass.set(&generate_password(24, true, true, true, true));
                            }
                            ui.checkbox(&mut self.draft_reveal, t!("Arată"));
                        });
                        ui.end_row();
                    }

                    for (i, f) in kind.fields.iter().enumerate() {
                        let Some(value) = self.draft_fields.get_mut(i) else { break };
                        card_label(ui, f.label);
                        let reveal = !f.secret || self.draft_reveal;
                        if f.lines {
                            secret_lines_field(ui, &format!("draft_field_{i}"), value, field_width, reveal, f.label);
                        } else {
                            secret_field(ui, &format!("draft_field_{i}"), value, field_width, reveal, f.label);
                        }
                        ui.horizontal(|ui| {
                            if f.secret && kind.password.is_none() && i == kind.fields.iter().position(|g| g.secret).unwrap_or(0) {
                                ui.checkbox(&mut self.draft_reveal, t!("Arată"));
                            } else if !f.hint.is_empty() {
                                ui.label(egui::RichText::new(f.hint).small().color(egui::Color32::from_rgb(110, 122, 138)));
                            }
                        });
                        ui.end_row();
                    }

                    if !kind.web {
                        card_label(ui, t!("Dosar"));
                        egui::ComboBox::from_id_salt("entry_folder")
                            .width(field_width.min(260.0))
                            .selected_text(if self.draft_cat.trim().is_empty() {
                                t!("Fără dosar")
                            } else {
                                show(&self.draft_cat)
                            })
                            .show_ui(ui, |ui| {
                                for folder in &folders {
                                    ui.selectable_value(&mut self.draft_cat, folder.clone(), show(folder));
                                }
                            });
                        ui.label("");
                        ui.end_row();
                        return;
                    }

                    card_label(ui, t!("Adresă"));
                    field(ui, egui::TextEdit::singleline(&mut self.draft_url).hint_text("https://…").desired_width(field_width), t!("Adresă"));
                    if umbra_win::web_address(&self.draft_url).is_some()
                        && ui
                            .add_sized(BUTTON, egui::Button::new(t!("Deschide")))
                            .on_hover_text(t!("Deschide site-ul în browser, ca să schimbi parola și acolo"))
                            .clicked()
                    {
                        if let Err(e) = umbra_win::open_in_browser(&self.draft_url) {
                            self.status_banner = Some((tf!("Pagina nu s-a putut deschide: {e}"), true));
                        }
                    } else {
                        ui.label("");
                    }
                    ui.end_row();

                    card_label(ui, t!("Dosar"));
                    egui::ComboBox::from_id_salt("entry_folder")
                        .width(field_width.min(260.0))
                        .selected_text(if self.draft_cat.trim().is_empty() {
                            t!("Fără dosar")
                        } else {
                            show(&self.draft_cat)
                        })
                        .show_ui(ui, |ui| {
                            for folder in &folders {
                                ui.selectable_value(&mut self.draft_cat, folder.clone(), show(folder));
                            }
                        });
                    ui.label("");
                    ui.end_row();
                });

            if let Some(kind) = new_kind {
                self.set_draft_kind(kind);
            }

            ui.add_space(10.0);
            let kind = spec(self.draft_kind);
            card_label(ui, kind.notes);
            // Notes keep egui's editor (several lines, a cursor anywhere), without its undo
            // history: the snapshots it holds are dropped every frame, and freed memory is wiped.
            let notes = egui::TextEdit::multiline(&mut *self.draft_notes)
                .id(notes_editor_id())
                .desired_width(f32::INFINITY)
                .desired_rows(if self.draft_kind == EntryKind::Note { 12 } else { 4 })
                .show(ui);
            called(notes.response, kind.notes);
            forget_editor_history(ui.ctx(), notes_editor_id());
        });
        if self.close_ask.is_some() {
            self.render_close_ask(ui, boxed.response.rect);
        }
        close_now
    }

    /// Saves the entry being edited (or the new one), encrypted, then shows it.
    fn save_draft(&mut self, ctx: &egui::Context) {
        if self.draft_title.trim().is_empty() {
            self.status_banner = Some((t!("Introdu un nume pentru element.").into(), true));
            return;
        }
        let kind = spec(self.draft_kind);
        let with_account = kind.web && !self.draft_sign_in.is_empty();
        if self.draft_kind == EntryKind::Login && !with_account && self.draft_pass.is_empty() {
            self.status_banner = Some((t!("Parola nu poate fi goală.").into(), true));
            return;
        }
        let now = Utc::now().timestamp();
        let saved_folder = self.draft_cat.clone();
        let Some(vault) = self.vault.as_ref() else { return };
        let id = match self.selected_id.clone().map_or_else(|| vault.new_id("e"), Ok) {
            Ok(id) => id,
            Err(e) => {
                self.status_banner = Some((tf!("Elementul nu a putut fi salvat: {e}"), true));
                return;
            }
        };
        // The 2FA code of an element made in Pro stays as it is.
        let editing = self.selected_id.as_ref().and(self.active_secret.as_ref());
        let totp = editing.and_then(|s| s.totp.clone());

        let mut custom_fields: Vec<CustomField> = kind
            .fields
            .iter()
            .zip(&self.draft_fields)
            .filter(|(_, value)| !value.as_str().trim().is_empty())
            .map(|(f, value)| CustomField {
                name: f.name.to_owned(),
                value: SecretString::new(value.as_str().trim()),
                is_secret: f.secret,
            })
            .collect();
        custom_fields.extend(self.draft_other_fields.iter().cloned());
        if with_account {
            custom_fields.push(CustomField {
                name: SIGN_IN_FIELD.to_owned(),
                value: SecretString::new(&self.draft_sign_in),
                is_secret: false,
            });
        }
        let created_at = editing
            .map(|s| s.created_at)
            .filter(|t| *t > 0)
            .unwrap_or(now);

        let entry = VaultEntrySecret {
            id: id.clone(),
            title: self.draft_title.clone(),
            username: if kind.user.is_some() { self.draft_user.clone() } else { String::new() },
            password: SecretString::new(if kind.password.is_some() && !with_account { self.draft_pass.as_str() } else { "" }),
            url: if kind.web { self.draft_url.clone() } else { String::new() },
            category: self.draft_cat.clone(),
            notes: SecretString::new(self.draft_notes.as_str()),
            totp,
            custom_fields,
            created_at,
            updated_at: now,
            password_history: Vec::new(),
            kind: self.draft_kind,
        };

        if let Some(ref mut v) = self.vault {
            match umbra_win::awake(|| v.upsert_entry(entry)) {
                Ok(()) => {
                    self.selected_folder = Some(saved_folder);
                    self.close_editor(ctx);
                    self.select_entry(&id);
                    self.status_banner =
                        Some((t!("Element salvat.").into(), false));
                }
                Err(e) => self.status_banner = Some((e.to_string(), true)),
            }
        }
    }

    /// Leaves the entry editor and wipes everything typed in it.
    fn close_editor(&mut self, ctx: &egui::Context) {
        self.edit_mode = false;
        self.close_ask = None;
        self.draft_reveal = false;
        self.draft_pass.zeroize();
        self.draft_notes.zeroize();
        for f in &mut self.draft_fields {
            f.zeroize();
        }
        self.draft_other_fields.clear();
        ctx.memory_mut(|m| m.data.remove::<egui::text_edit::TextEditState>(notes_editor_id()));
    }

    fn render_import_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Import");
        ui.separator();
        if self.import_job.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(t!("Import în curs… Durează de obicei câteva secunde."));
            });
            return;
        }

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.strong("KeePass (.kdbx v3/v4)");
            ui.horizontal(|ui| {
                field(ui, egui::TextEdit::singleline(&mut self.import_kdbx_path).desired_width(300.0), "KeePass (.kdbx v3/v4)");
                if ui.button(t!("Alege .kdbx")).clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("KeePass", &["kdbx"])
                        .pick_file()
                    {
                        self.import_kdbx_path = p.to_string_lossy().into_owned();
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label(t!("Fișier-cheie KeePass (opțional):"));
                field(ui, egui::TextEdit::singleline(&mut self.import_kdbx_keyfile).desired_width(240.0), t!("Fișier-cheie KeePass (opțional):"));
                if ui.button(t!("Alege cheia...")).clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        self.import_kdbx_keyfile = p.to_string_lossy().into_owned();
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label(t!("Parola .kdbx:"));
                secret_field(ui, "import_kdbx_pass", &mut self.import_kdbx_pass, 220.0, false, t!("Parola .kdbx:"));
                if ui.button(t!("Importă KDBX")).clicked() {
                    let p = PathBuf::from(self.import_kdbx_path.trim());
                    // The import protocol takes a `String`; it is wiped when freed.
                    let pw = if self.import_kdbx_pass.is_empty() {
                        None
                    } else {
                        Some(self.import_kdbx_pass.as_str().to_owned())
                    };
                    let keyfile_path = self.import_kdbx_keyfile.trim().to_owned();
                    let source = (|| {
                        let keyfile = if keyfile_path.is_empty() {
                            None
                        } else {
                            Some(read_import_file(std::path::Path::new(&keyfile_path))?.to_vec())
                        };
                        Ok::<_, String>(ImportSource::KeepassKdbx {
                            data: read_import_file(&p)?.to_vec(),
                            password: pw,
                            keyfile,
                        })
                    })();
                    self.run_gui_import(source);
                    self.import_kdbx_pass.zeroize();
                }
            });
        });

        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.strong(t!("Fișier CSV sau KeePass XML"));
            ui.horizontal(|ui| {
                field(ui, egui::TextEdit::singleline(&mut self.import_text_path).desired_width(300.0), t!("Fișier CSV sau KeePass XML"));
                if ui.button(t!("Alege CSV/XML")).clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("CSV/XML", &["csv", "xml"])
                        .pick_file()
                    {
                        self.import_text_path = p.to_string_lossy().into_owned();
                    }
                }
            });
            ui.horizontal(|ui| {
                if ui.button(t!("Importă CSV")).clicked() {
                    let p = PathBuf::from(self.import_text_path.trim());
                    let source = read_import_file(&p)
                        .map(|data| ImportSource::GenericCsv { data: data.to_vec() });
                    self.run_gui_import(source);
                }
                if ui.button(t!("Importă KeePass XML")).clicked() {
                    let p = PathBuf::from(self.import_text_path.trim());
                    let source = read_import_file(&p)
                        .map(|data| ImportSource::KeepassXml { data: data.to_vec() });
                    self.run_gui_import(source);
                }
            });
            ui.collapsing(t!("Chrome, Edge, Brave: cum exporți parolele în CSV"), |ui| {
                ui.label(
                    t!("Browserul păstrează parolele legate de el. Le exporți într-un fișier CSV, \
                     apoi îl imporți aici. După import, șterge fișierul CSV și golește Coșul de \
                     reciclare: în el parolele sunt necriptate."),
                );
                ui.add_space(4.0);
                for (browser, address) in [
                    ("Chrome", "chrome://password-manager/settings"),
                    ("Edge", "edge://settings/passwords"),
                    ("Brave", "brave://password-manager/settings"),
                ] {
                    ui.horizontal(|ui| {
                        ui.label(tf!("{browser}: deschide"));
                        ui.monospace(address);
                        if ui.small_button(t!("Copiază")).clicked() {
                            ui.ctx().copy_text(address.to_owned());
                        }
                    });
                }
                ui.label(t!("Acolo alegi „Exportă parolele” și salvezi fișierul CSV."));
            });
        });

        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.strong("Firefox");
            let profiles = self
                .import_firefox_profiles
                .get_or_insert_with(firefox_profiles)
                .clone();
            if profiles.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(t!("Nu am găsit niciun profil Firefox cu parole salvate."));
                    if ui.small_button(t!("Caută din nou")).clicked() {
                        self.import_firefox_profiles = None;
                    }
                });
                return;
            }
            if self.import_firefox_choice >= profiles.len() {
                self.import_firefox_choice = 0;
            }
            ui.horizontal(|ui| {
                if profiles.len() > 1 {
                    egui::ComboBox::from_id_salt("firefox_profile")
                        .selected_text(&profiles[self.import_firefox_choice].name)
                        .show_ui(ui, |ui| {
                            for (index, profile) in profiles.iter().enumerate() {
                                ui.selectable_value(
                                    &mut self.import_firefox_choice,
                                    index,
                                    &profile.name,
                                );
                            }
                        });
                } else {
                    ui.label(tf!("Profil: {}", profiles[0].name));
                }
                if self.import_firefox_ask_in_window {
                    ui.label(t!("Parola principală Firefox:"));
                    secret_field(ui, "import_firefox_pass", &mut self.import_firefox_pass, 180.0, false, t!("Parola principală Firefox:"));
                }
                if ui.button(t!("Importă din Firefox")).clicked() {
                    let profile = profiles[self.import_firefox_choice].clone();
                    self.run_firefox_import(&profile);
                }
            });
        });
    }

    /// Imports a Firefox profile; its primary password, when it has one, is asked when the
    /// importer says so.
    fn run_firefox_import(&mut self, profile: &FirefoxProfile) {
        let password = if self.import_firefox_pass.is_empty() {
            None
        } else {
            Some(self.import_firefox_pass.as_str().to_owned())
        };
        self.import_firefox_pass.zeroize();
        self.start_firefox_import(profile.clone(), password, 0);
    }

    fn start_firefox_import(&mut self, profile: FirefoxProfile, password: Option<String>, tries: u8) {
        let dir = profile.clone();
        self.import_job = Some(ImportJob {
            handle: std::thread::spawn(move || fetch_import(firefox_source(&dir, password)?)),
            firefox: Some((profile, tries)),
        });
    }

    fn run_gui_import(&mut self, source: Result<ImportSource, String>) {
        let source = match source {
            Ok(source) => source,
            Err(e) => return self.report_import(Err(ImportError::Other(e))),
        };
        self.import_job = Some(ImportJob {
            handle: std::thread::spawn(move || fetch_import(source)),
            firefox: None,
        });
    }

    /// Finishes an import whose importer is done: adds its answer to the vault in one save, or
    /// asks the Firefox primary password and runs the importer again.
    fn poll_import_job(&mut self, ctx: &egui::Context) {
        let Some(job) = &self.import_job else {
            return;
        };
        if !job.handle.is_finished() {
            ctx.request_repaint_after(Duration::from_millis(150));
            return;
        }
        let job = self.import_job.take().expect("checked above");
        let result = job
            .handle
            .join()
            .unwrap_or_else(|_| Err(ImportError::Other(t!("importul s-a oprit neașteptat").into())));
        if let (Err(ImportError::FirefoxPassword { wrong }), Some((profile, tries))) =
            (&result, job.firefox.as_ref())
        {
            return self.ask_firefox_password(profile.clone(), *wrong, *tries);
        }
        if job.firefox.is_some() {
            self.import_firefox_ask_in_window = false;
        }
        let outcome = match (result, self.vault.as_mut()) {
            (Ok(resp), Some(vault)) => apply_import(vault, &resp),
            (Ok(_), None) => return,
            (Err(e), _) => Err(e),
        };
        self.report_import(outcome);
    }

    /// Three tries on the secure desktop, then the import stops.
    fn ask_firefox_password(&mut self, profile: FirefoxProfile, wrong: bool, tries: u8) {
        if tries >= 3 {
            self.status_banner = Some((t!("Parola principală Firefox nu se potrivește.").into(), true));
            return;
        }
        let message = if wrong {
            t!("Parola nu se potrivește. Tastează parola principală a profilului Firefox.")
        } else {
            t!("Profilul Firefox are o parolă principală. Tastează-o ca să-i citesc parolele.")
        };
        match self.ask_secure(t!("Parola principală Firefox"), message, false) {
            SecureAsk::Got(p) => {
                self.start_firefox_import(profile, Some(p.as_str().to_owned()), tries + 1);
            }
            SecureAsk::Cancelled => {
                self.status_banner = Some((t!("Importul din Firefox a fost anulat.").into(), true));
            }
            SecureAsk::UseWindow => {
                self.import_firefox_ask_in_window = true;
                self.status_banner = Some((format!("Firefox: {message}"), true));
            }
        }
    }

    fn report_import(&mut self, result: Result<ImportOutcome, ImportError>) {
        match result {
            Ok(ImportOutcome {
                added: count,
                already_there,
                warnings,
            }) => {
                let mut msg = if count == 0 && already_there > 0 {
                    tf!(
                        "Nimic nou de importat: toate cele {already_there} elemente sunt deja în seif."
                    )
                } else if count == 0 {
                    if warnings.is_empty() {
                        t!("Nu au fost găsite parole de importat.").to_owned()
                    } else {
                        tf!(
                            "Importul nu a găsit parole care pot fi adăugate: {}",
                            warnings.join("; ")
                        )
                    }
                } else {
                    tf!("Import reușit: {count} elemente adăugate.")
                };
                if count > 0 && already_there > 0 {
                    msg.push_str(&tf!(
                        " Alte {already_there} erau deja în seif și nu au fost adăugate din nou."
                    ));
                }
                if count > 0 && !warnings.is_empty() {
                    msg.push_str(&tf!(" Atenție: {}", warnings.join("; ")));
                }
                self.status_banner = Some((msg, count + already_there == 0));
            }
            Err(e) => {
                self.status_banner = Some((tf!("Importul a eșuat: {e}"), true));
            }
        }
    }

    /// Etapa F: every protection as Windows reports it now, read back every few seconds.
    fn refresh_protections(&mut self) {
        if self
            .protections_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(3))
        {
            return;
        }
        let m = umbra_win::mitigation_status();
        let mut list = Vec::new();
        if let Some(p) = self.vault.as_ref().map(|v| v.key_protection()) {
            list.push((p.locked_in_ram, n!("Cheia seifului blocată în RAM")));
            list.push((p.encrypted_in_ram, n!("Cheia seifului criptată în RAM")));
        }
        list.push((umbra_win::process_memory_closed(), n!("Memoria Umbra închisă altor programe")));
        list.push((m.signed_images_only, n!("Se încarcă doar biblioteci semnate")));
        list.push((m.extension_points_blocked, n!("Extensiile injectate de alte programe sunt blocate")));
        list.push((m.unsafe_images_blocked, n!("Bibliotecile din rețea și din dosare nesigure sunt blocate")));
        list.push((m.dynamic_code_blocked, n!("Codul generat în timpul rulării e interzis")));
        list.push((
            self.hwnd_isize.is_some_and(umbra_win::capture_exclusion_active),
            n!("Fereastra e ascunsă din capturile de ecran"),
        ));
        list.push((self.secure_entry_active(), n!("Parolele se tastează pe ecranul securizat")));
        list.push((self.session_watcher.is_some(), n!("Blocare la Win+L, schimbarea utilizatorului și repaus")));
        list.push((self.wer_excluded, n!("Fără copii ale memoriei la o cădere")));
        list.push((!umbra_win::debugger_attached(), n!("Niciun depanator atașat")));
        self.protections = list;
        self.protections_at = Some(Instant::now());
    }

    /// The copy at closing, written outside the window; made only if something changed since the
    /// newest copy.
    fn start_copies(&mut self) {
        // On a drive that was just pulled out there is nothing to copy.
        let Some(vault) = self.vault.as_ref().filter(|v| vault_backup::supported(v) && v.path().exists()) else {
            return;
        };
        let closing = match vault.file_bytes() {
            Ok(closing) => closing,
            Err(e) => {
                // Shown after what locking itself says.
                let _ = self.copies_link.0.send(Err(no_closing_copy(e)));
                return;
            }
        };
        let work = vault_backup::Work { vault_path: vault.path().to_path_buf(), closing, keep: self.copies_kept };
        let (report_to, wake) = (self.copies_link.0.clone(), self.wake.clone());
        work.start(move |report| {
            let _ = report_to.send(report);
            if let Some(ctx) = wake {
                ctx.request_repaint();
            }
        });
        if cfg!(test) {
            vault_backup::wait(Duration::from_secs(60));
        }
    }

    fn copies_poll(&mut self) {
        while let Ok(report) = self.copies_link.1.try_recv() {
            if let Err(e) = report {
                self.status_banner = Some((e, true));
            }
        }
    }

    fn restore_copy(&mut self, copy: &std::path::Path, when: &str) {
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        match umbra_win::awake(|| vault_backup::restore(vault, copy)) {
            Ok((entries, _before)) => {
                crate::versions::went_back(vault);
                // Nothing changed by the user: no copy at this lock.
                self.vault = None;
                // What is in memory describes the file from before: lock, then open the copy.
                self.lock_saying(
                    &tf!(
                        "Seiful a revenit la copia din {when} ({entries} elemente) și a fost blocat. Deschide-l cu parola valabilă la data copiei (sau cu codurile de recuperare de atunci). Starea de dinainte e păstrată ca o copie; o poți restaura la fel."
                    ),
                );
            }
            Err(e) => self.status_banner = Some((e, true)),
        }
    }
}

/// A pasted or typed code as displayed: upper case, no separators, O/I/L read as 0/1/1.
fn notes_editor_id() -> egui::Id {
    egui::Id::new("umbra_entry_notes_editor")
}

/// Drops an egui editor's undo history, which keeps snapshots of the text.
fn forget_editor_history(ctx: &egui::Context, id: egui::Id) {
    if let Some(mut state) = egui::TextEdit::load_state(ctx, id) {
        state.clear_undoer();
        state.store(ctx, id);
    }
}

fn normalize_code(typed: &str) -> Zeroizing<String> {
    Zeroizing::new(typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect())
}

pub fn run_gui() -> Result<(), String> {
    // Etapa F / H4: the states are read back from Windows by the protection panel.
    let _ = umbra_win::apply_process_hardening();
    let _ = umbra_win::restrict_process_access();

    // Started from the Desktop shortcut ("Rulare: maximizat") Windows shows it maximized from
    // the first frame; a maximize asked by the program itself flickered (Etapa F).
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1180.0, 720.0])
        .with_min_inner_size([1000.0, 600.0])
        .with_title(title_bar::WINDOW_NAME)
        // Umbra draws its own title bar (title_bar.rs): Windows 10 would paint its accent colour.
        .with_decorations(false);
    // The title bar and taskbar icon; umbra.exe carries the same logo as a resource (build.rs).
    if let Some(icon) = logo_icon() {
        if icon.width == icon.height {
            umbra_win::secure_desktop::set_watermark(icon.width, &icon.rgba);
        }
        viewport = viewport.with_icon(Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        centered: true,
        ..Default::default()
    };

    let ended = eframe::run_native(
        "UmbraVaultFree",
        options,
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(umbra_visuals());
            cc.egui_ctx.style_mut(|style| {
                style.spacing.window_margin = egui::Margin::symmetric(22.0, 18.0);
            });
            // The window and the graphics driver are loaded: from here on only signed DLLs.
            let _ = umbra_win::apply_signed_images_only();
            let mut app = UmbraGuiApp::new();
            app.logo = load_logo(&cc.egui_ctx);
            app.icons = load_icons(&cc.egui_ctx);
            app.start_protections(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| format!("GUI startup error: {e}"));
    // The window is gone; the copies it started are finished.
    vault_backup::wait(Duration::from_secs(300));
    ended
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use umbra_win::memscan::count_secret_in_own_memory;

    /// A secret of letters, made on the heap only, and the inverse that finds it.
    fn heap_secret() -> (String, Vec<u8>) {
        let mut bytes = vec![0u8; 40];
        umbra_crypto::fill_random(&mut bytes).unwrap();
        bytes.iter_mut().for_each(|b| *b = b'a' + (*b % 26));
        let inverse = bytes.iter().map(|b| !b).collect();
        (String::from_utf8(bytes).unwrap(), inverse)
    }

    #[test]
    fn a_lock_wipes_every_secret_typed_in_the_window() {
        let mut app = UmbraGuiApp::new();
        let (secret, inverse) = heap_secret();
        for field in [
            &mut app.password_input,
            &mut app.confirm_password_input,
            &mut app.decoy_password_input,
            &mut app.prepare_password,
            &mut app.migrate_password,
            &mut app.draft_pass,
            &mut app.import_kdbx_pass,
            &mut app.import_firefox_pass,
        ] {
            field.set(&secret);
        }
        app.draft_notes.push_str(&secret);
        app.gen_output.push_str(&secret);
        drop(secret);
        assert!(count_secret_in_own_memory(&inverse) >= 9, "the search does not see the fields");

        app.panic_lock();
        assert!(app.password_input.is_empty() && app.draft_pass.is_empty());
        assert!(app.draft_notes.is_empty() && app.gen_output.is_empty());
        assert_eq!(count_secret_in_own_memory(&inverse), 0, "a lock left a typed secret in memory");
    }

    /// An open vault with one entry, for the checks. Returns the folder to delete.
    pub(super) fn app_with_entry() -> (UmbraGuiApp, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "umbra_gui_test_{}",
            hex::encode(umbra_crypto::random_array::<6>().unwrap())
        ));
        let path = dir.join("vault.dat");
        vault_v2::create_vault_v2(vault_v2::CreateV2Params {
            path: &path,
            total_blocks: 512,
            password: b"parola test",
            keyfile: None,
            decoy_password: None,
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        let mut guard = AttemptGuard::default();
        let mut vault =
            vault_v2::unlock(&path, b"parola test", None, KdfProfile::TestOnly, &mut guard).unwrap();
        vault
            .upsert_entry(VaultEntrySecret {
                id: "e_test".into(),
                title: "Test".into(),
                username: String::new(),
                password: SecretString::new("nu-trebuie-tastata"),
                url: String::new(),
                category: "General".into(),
                notes: SecretString::default(),
                totp: None,
                custom_fields: Vec::new(),
                created_at: 0,
                updated_at: 0,
                password_history: Vec::new(),
                kind: Default::default(),
            })
            .unwrap();
        let mut app = UmbraGuiApp::new();
        app.vault = Some(vault);
        (app, dir)
    }

    /// An element made in Pro, edited here: what Free does not show stays in it.
    #[test]
    fn what_belongs_to_pro_stays_in_an_edited_element() {
        let ctx = egui::Context::default();
        let (mut app, dir) = app_with_entry();
        let field = |name: &str, value: &str| CustomField { name: name.into(), value: SecretString::new(value), is_secret: true };
        let mut made = app.vault.as_ref().unwrap().read_entry("e_test").unwrap();
        let mut code = umbra_crypto::TotpConfig::default();
        code.secret_base32 = SecretString::new("JBSWY3DPEHPK3PXP");
        code.digits = 8;
        made.totp = Some(code);
        made.custom_fields = vec![field(&format!("{ATTACHMENT_FIELD}act.pdf"), "parola: x; cod: 00"), field("Altceva", "1")];
        app.vault.as_mut().unwrap().upsert_entry(made.clone()).unwrap();
        let mut with_account = made.clone();
        with_account.id = "e_cont".into();
        with_account.password = SecretString::default();
        with_account.custom_fields.push(field(SIGN_IN_FIELD, "Google"));
        app.vault.as_mut().unwrap().upsert_entry(with_account).unwrap();
        let mut card = made.clone();
        card.id = "e_card".into();
        card.kind = EntryKind::Card;
        card.totp = None;
        card.custom_fields.push(field("CVV", "123"));
        app.vault.as_mut().unwrap().upsert_entry(card).unwrap();

        for id in ["e_test", "e_cont", "e_card"] {
            let before = app.vault.as_ref().unwrap().read_entry(id).unwrap();
            app.select_entry(id);
            app.start_edit_current();
            assert!(!app.draft_changed());
            app.draft_title = "Alt titlu".into();
            app.save_draft(&ctx);
            assert!(!app.edit_mode, "{:?}", app.status_banner);
            let after = app.vault.as_ref().unwrap().read_entry(id).unwrap();
            assert_eq!(after.title, "Alt titlu");
            assert_eq!(after.kind, before.kind);
            assert_eq!(after.sign_in(), before.sign_in());
            let code = |e: &VaultEntrySecret| e.totp.as_ref().map(|t| (t.secret_base32.expose().to_owned(), t.digits, t.period));
            assert_eq!(code(&after), code(&before));
            let fields = |e: &VaultEntrySecret| {
                let mut all: Vec<_> = e.custom_fields.iter().map(|f| (f.name.clone(), f.value.expose().to_owned())).collect();
                all.sort();
                all
            };
            assert_eq!(fields(&after), fields(&before));
        }
        // An earlier password stays too.
        app.select_entry("e_test");
        app.start_edit_current();
        app.draft_pass.set("alta parola");
        app.save_draft(&ctx);
        let after = app.vault.as_ref().unwrap().read_entry("e_test").unwrap();
        assert_eq!(after.password_history[0].password.expose(), "nu-trebuie-tastata");
        // The export takes the code out as well.
        let items = crate::export::collect(app.vault.as_ref().unwrap(), true).unwrap();
        assert!(items.iter().any(|i| i.totp.as_deref().is_some_and(|t| t.contains("JBSWY3DPEHPK3PXP") && t.contains("digits=8"))));
        app.vault = None;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Ctrl+B and Ctrl+C copy from the chosen element, and only then.
    #[test]
    fn ctrl_b_and_ctrl_c_copy_from_the_chosen_element() {
        let ctx = egui::Context::default();
        let (mut app, dir) = app_with_entry();
        let press = |app: &mut UmbraGuiApp, event: egui::Event| {
            app.status_banner = None;
            let input = egui::RawInput { modifiers: egui::Modifiers::COMMAND, events: vec![event], ..Default::default() };
            let _ = ctx.run(input, |ctx| app.copy_keys(ctx));
            app.status_banner.clone().map(|(text, _)| text)
        };
        let ctrl_b = egui::Event::Key {
            key: egui::Key::B,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        };
        assert_eq!(press(&mut app, egui::Event::Copy), None, "nimic ales, nimic copiat");
        app.select_entry("e_test");
        assert_eq!(press(&mut app, ctrl_b.clone()).as_deref(), Some("Elementul nu are utilizator."));
        app.active_secret.as_mut().unwrap().password = SecretString::default();
        assert_eq!(press(&mut app, egui::Event::Copy).as_deref(), Some("Elementul nu are parolă."));
        app.edit_mode = true;
        assert_eq!(press(&mut app, egui::Event::Copy), None, "în editor, Ctrl+C e al câmpurilor");
        assert_eq!(press(&mut app, ctrl_b), None);
        app.vault = None;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// SEC-32: a program that holds the clipboard open does not make Umbra forget that a
    /// password is on it. The clipboard here is a pretended one: the real one is the person's.
    #[test]
    fn a_busy_clipboard_is_emptied_later() {
        use umbra_win::ClipboardClear::{Busy, Cleared, ReplacedByOther};
        let ctx = egui::Context::default();
        let mut app = UmbraGuiApp::new();
        let due = |app: &mut UmbraGuiApp| app.clipboard_clear_at = Some(Instant::now());
        app.clipboard_seq = Some(7);
        app.clipboard_busy_since = Some(Instant::now() - Duration::from_secs(11));
        due(&mut app);
        app.clipboard_tick_with(&ctx, |_| Busy);
        assert_eq!((app.clipboard_seq, app.clipboard_clear_at.is_some()), (Some(7), true), "given up");
        assert!(app.status_banner.take().is_some_and(|(_, bad)| bad), "nothing said");
        due(&mut app);
        app.clipboard_tick_with(&ctx, |_| Busy);
        assert!(app.status_banner.is_none(), "said again and again");

        app.clear_clipboard_with(|_| Busy);
        assert_eq!((app.clipboard_seq, app.clipboard_clear_at.is_some()), (Some(7), true), "given up by the lock");
        due(&mut app);
        app.clipboard_tick_with(&ctx, |seq| if seq == 7 { Cleared } else { ReplacedByOther });
        assert_eq!((app.clipboard_seq, app.clipboard_clear_at.is_some()), (None, false));
        assert!(app.status_banner.take().is_some_and(|(_, bad)| !bad));
    }

    /// SEC-50: a new element never takes the place of another.
    #[test]
    fn a_new_element_has_a_long_id() {
        let ctx = egui::Context::default();
        let (mut app, dir) = app_with_entry();
        app.start_new_entry();
        app.draft_title = "Nou".into();
        app.draft_pass.set("o parola noua");
        app.save_draft(&ctx);
        only_long_id_beside_the_first(app, dir);
    }

    fn only_long_id_beside_the_first(mut app: UmbraGuiApp, dir: PathBuf) {
        let ids: Vec<String> = app.vault.take().unwrap().entries().iter().map(|e| e.id.clone()).collect();
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(ids.len(), 2);
        let new = ids.iter().find(|id| *id != "e_test").unwrap();
        assert!(new.split_once('_').unwrap().1.len() >= 32, "{new}");
    }

    /// A new vault without a password, or with the same one twice: said in the words used by
    /// the rest of the window.
    #[test]
    fn a_new_vault_says_what_its_passwords_lack() {
        let mut app = UmbraGuiApp::new();
        app.try_create();
        assert_eq!(app.auth_error.as_deref(), Some("Parola principală nu poate fi goală."));
        app.password_input.set("o parola");
        app.confirm_password_input.set("o parola");
        app.decoy_password_input.set("o parola");
        app.try_create();
        assert_eq!(app.auth_error.as_deref(), Some("Parola alternativă trebuie să fie diferită de parola principală."));
    }

    /// A master password that is easy to guess is said once; typed again, it is the person's choice.
    #[test]
    fn an_easy_master_password_is_asked_twice() {
        let dir = std::env::temp_dir().join(format!("umbra_usoara_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nou.dat");
        let mut app = UmbraGuiApp::new();
        app.use_tpm_on_create = false;
        app.vault_path_str = path.to_string_lossy().into_owned();
        let create = |app: &mut UmbraGuiApp| {
            app.password_input.set("1234");
            app.confirm_password_input.set("1234");
            app.try_create();
        };
        create(&mut app);
        assert!(app.auth_error.as_deref().is_some_and(|e| e.contains("ușor de ghicit")), "{:?}", app.auth_error);
        assert!(app.password_input.is_empty() && !path.exists());
        create(&mut app);
        assert!(path.exists(), "{:?}", app.auth_error);
        // The same when it is changed.
        for (new, changed) in [("4321", false), ("4321", true), ("patru cuvinte la rand", true)] {
            app.mp_current.set(if new == "4321" { "1234" } else { "4321" });
            app.mp_new.set(new);
            app.mp_confirm.set(new);
            app.change_master_password();
            let (said, bad) = app.status_banner.clone().unwrap();
            assert_eq!(!bad, changed, "{new}: {said}");
        }
        app.vault = None;
        vault_backup::wait(Duration::from_secs(60));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The copy at closing that cannot be made is said, not left out in silence.
    #[test]
    fn a_missing_copy_at_closing_is_said() {
        let (mut app, dir) = app_with_entry();
        let path = app.vault.as_ref().unwrap().path().to_path_buf();
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, bytes).unwrap();
        app.panic_lock();
        app.copies_poll();
        let (said, bad) = app.status_banner.clone().unwrap();
        let _ = std::fs::remove_dir_all(dir);
        assert!(bad && said.contains("Copia de la închidere nu s-a făcut"), "{said}");
    }

    /// A path typed without a folder means one in "Date", where the settings look for it at the
    /// next start; it used to mean the folder Umbra was started from.
    #[test]
    fn a_short_path_is_the_same_vault_at_the_next_start() {
        let wanted = places::data_dir().join("fara-dosar.dat").to_string_lossy().into_owned();
        let steps: [fn(&mut UmbraGuiApp); 4] = [
            UmbraGuiApp::try_unlock,
            UmbraGuiApp::try_create,
            UmbraGuiApp::try_recover,
            UmbraGuiApp::try_recover_v2,
        ];
        for step in steps {
            let mut app = UmbraGuiApp::new();
            app.vault_path_str = " fara-dosar.dat ".into();
            step(&mut app);
            assert!(app.auth_error.is_some());
            assert_eq!(app.vault_path_str, wanted);
        }
    }

    /// The codes opened the vault: "the vault was locked" is no longer true, so it goes. An
    /// error stays (for example a password left on the clipboard).
    #[test]
    fn codes_that_open_the_vault_take_away_the_old_news() {
        let dir = std::env::temp_dir().join(format!(
            "umbra_gui_test_{}",
            hex::encode(umbra_crypto::random_array::<6>().unwrap())
        ));
        let path = dir.join("vault.dat");
        let kit = vault_v2::create_vault_v2(vault_v2::CreateV2Params {
            path: &path,
            total_blocks: 512,
            password: b"parola test",
            keyfile: None,
            decoy_password: None,
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        let codes: Vec<String> = PrintableKit::from_kit(kit)
            .unwrap()
            .codes
            .iter()
            .map(|(_, groups)| groups.iter().map(|g| g.as_str()).collect::<Vec<_>>().join("-"))
            .collect();
        let mut left = Vec::new();
        for old in [("Seiful a fost blocat.", false), ("Clipboardul e ocupat.", true)] {
            let mut app = UmbraGuiApp::new();
            app.vault_path_str = path.to_string_lossy().into_owned();
            app.recover_code_1 = codes[0].clone().into();
            app.recover_code_2 = codes[1].clone().into();
            app.status_banner = Some((old.0.into(), old.1));
            app.try_recover_v2();
            assert!(app.recovery_pending.is_some(), "{:?}", app.auth_error);
            left.push(app.status_banner.take().map(|(text, _)| text));
        }
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(left, [None, Some("Clipboardul e ocupat.".to_owned())]);
    }

    /// The smallest window Umbra can have.
    const SMALLEST: egui::Rect = egui::Rect { min: egui::Pos2::ZERO, max: egui::pos2(1000.0, 600.0) };

    /// Draws the open vault in the smallest window; the last frame, after the sizes settled.
    fn drawn(app: &mut UmbraGuiApp, ctx: &egui::Context, events: Vec<egui::Event>) -> egui::FullOutput {
        let input = |events| egui::RawInput { screen_rect: Some(SMALLEST), events, ..Default::default() };
        let mut out = ctx.run(input(events), |ctx| app.render_main_ui(ctx));
        for _ in 0..4 {
            out = ctx.run(input(Vec::new()), |ctx| app.render_main_ui(ctx));
        }
        out
    }

    /// Where a text is drawn whole, not cut by what scrolls.
    fn seen(out: &egui::FullOutput, text: &str) -> Option<egui::Rect> {
        out.shapes.iter().find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == text => {
                let rect = egui::Rect::from_min_size(t.pos, t.galley.size());
                (s.clip_rect.contains_rect(rect) && SMALLEST.contains_rect(rect)).then_some(rect)
            }
            _ => None,
        })
    }

    /// A vault that was used and is not there now is said to be missing; only who never had one
    /// is met by "Seif nou".
    #[test]
    fn a_missing_vault_is_not_met_by_a_new_one() {
        let (app, dir) = app_with_entry();
        let (here, gone) = (dir.join("vault.dat"), dir.join("nas").join("umbra_store.dat"));
        let recent = [gone.to_string_lossy().into_owned()];
        assert_eq!(first_screen(&here, &recent, None), (AuthMode::Unlock, None));
        assert_eq!(first_screen(&gone, &[], None), (AuthMode::Create, None));
        for (recent, missing) in [(&recent[..], None), (&[], gone.parent())] {
            let (mode, why) = first_screen(&gone, recent, missing);
            assert_eq!(mode, AuthMode::Unlock);
            assert!(why.unwrap().contains(&*missing.unwrap_or(&gone).to_string_lossy()));
        }
        drop(app);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// "Salvează" is in sight in the smallest window, and
    /// a click on it saves.
    #[test]
    fn save_is_always_in_sight() {
        let (mut app, dir) = app_with_entry();
        let mut wrong = Vec::new();
        for place in ["lista"] {
            let ctx = egui::Context::default();
            app.select_entry("e_test");
            app.start_edit_current();
            app.draft_title.clear();
            app.status_banner = None;
            let out = drawn(&mut app, &ctx, Vec::new());
            let (Some(save), Some(_)) = (seen(&out, "✔ Salvează"), seen(&out, "Anulează")) else {
                wrong.push(format!("{place}: nu se vede"));
                continue;
            };
            let button = |pressed| egui::Event::PointerButton {
                pos: save.center(),
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            drawn(&mut app, &ctx, vec![egui::Event::PointerMoved(save.center())]);
            drawn(&mut app, &ctx, vec![button(true)]);
            drawn(&mut app, &ctx, vec![button(false)]);
            if app.status_banner.as_ref().map(|(text, _)| text.as_str()) != Some("Introdu un nume pentru element.") {
                wrong.push(format!("{place}: apăsat, nu salvează"));
            }
        }
        app.vault = None;
        let _ = std::fs::remove_dir_all(dir);
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// The names a screen reader gets, and how many things that can be pressed have none.
    fn names(out: &egui::FullOutput) -> (Vec<String>, Vec<String>) {
        let update = out.platform_output.accesskit_update.as_ref().expect("no accessibility tree");
        let (mut named, mut nameless) = (Vec::new(), Vec::new());
        for (_, node) in &update.nodes {
            if let Some(name) = node.name() {
                named.push(name.to_owned());
            } else if (node.default_action_verb() == Some(egui::accesskit::DefaultActionVerb::Click)
                || matches!(node.role(), egui::accesskit::Role::TextInput | egui::accesskit::Role::MultilineTextInput))
                // Not the bars that scroll, nor a whole window or box.
                && node.bounds().is_some_and(|b| b.width() > 3.0 && b.height() > 3.0 && b.height() < 300.0)
            {
                nameless.push(format!("{:?} {:?}", node.role(), node.bounds()));
            }
        }
        (named, nameless)
    }

    /// Every icon drawn by hand has a name for screen readers, in every menu.
    #[test]
    fn every_icon_has_a_name_for_screen_readers() {
        let (mut app, dir) = app_with_entry();
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        app.select_entry("e_test");
        app.selected_folder = Some("General".into());
        app.search_query = "te".into();
        let mut wrong = Vec::new();
        for menu in MenuGroup::ALL {
            app.menu = menu;
            let (named, nameless) = names(&drawn(&mut app, &ctx, Vec::new()));
            for name in ["Căutare", "Info", "Setări", "Blocare", "Ieșire", "Dosar nou", "Închide caseta", "Golește căutarea", "Test"] {
                if !named.iter().any(|n| n == name) {
                    wrong.push(format!("{}: lipsește „{name}”", menu.name()));
                }
            }
            wrong.extend(nameless.into_iter().map(|n| format!("{}: fără nume {n}", menu.name())));
        }
        app.status_banner = Some(("Un mesaj".into(), true));
        let (named, _) = names(&drawn(&mut app, &ctx, Vec::new()));
        if !named.iter().any(|n| n == "Închide mesajul") {
            wrong.push("mesajul: X-ul nu are nume".into());
        }
        let input = egui::RawInput { screen_rect: Some(SMALLEST), ..Default::default() };
        let (named, _) = names(&ctx.run(input, |ctx| app.render_title_bar(ctx)));
        for name in ["Minimizează", "Maximizează", "Închide"] {
            if !named.iter().any(|n| n == name) {
                wrong.push(format!("bara de titlu: lipsește „{name}”"));
            }
        }
        app.vault = None;
        let _ = std::fs::remove_dir_all(dir);
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The same on every screen of the tools: nothing that can be pressed or written in is
    /// without a name, and a password is never given instead of one.
    #[test]
    fn every_screen_has_names_for_screen_readers() {
        let (mut app, dir) = app_with_entry();
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        app.mp_current.set("nu-se-spune");
        let mut wrong = Vec::new();
        for tab in [
            NavTab::Vault,
            NavTab::Generator,
            NavTab::Security,
            NavTab::MasterPassword,
            NavTab::Chip,
            NavTab::Backups,
            NavTab::Settings,
        ] {
            app.active_tab = tab;
            let (named, nameless) = names(&drawn(&mut app, &ctx, Vec::new()));
            wrong.extend(nameless.into_iter().map(|n| format!("{tab:?}: fără nume {n}")));
            if named.iter().any(|n| n.contains("nu-se-spune")) {
                wrong.push(format!("{tab:?}: parola se spune"));
            }
        }
        app.active_tab = NavTab::Vault;
        app.open_guide();
        let (_, nameless) = names(&drawn(&mut app, &ctx, Vec::new()));
        wrong.extend(nameless.into_iter().map(|n| format!("ghidul: fără nume {n}")));
        app.guide = None;
        app.start_new_entry();
        let (named, nameless) = names(&drawn(&mut app, &ctx, Vec::new()));
        wrong.extend(nameless.into_iter().map(|n| format!("element nou: fără nume {n}")));
        if !named.iter().any(|n| n == "Parolă") {
            wrong.push("element nou: câmpul parolei nu are nume".into());
        }
        app.close_editor(&ctx);
        app.show_new_folder = true;
        app.show_import = true;
        let (_, nameless) = names(&drawn(&mut app, &ctx, Vec::new()));
        wrong.extend(nameless.into_iter().map(|n| format!("import: fără nume {n}")));
        app.panic_lock();
        let screen = || egui::RawInput { screen_rect: Some(SMALLEST), ..Default::default() };
        for mode in [AuthMode::Unlock, AuthMode::Create, AuthMode::Recover] {
            app.set_auth_mode(mode);
            let _ = ctx.run(screen(), |ctx| app.render_auth_ui(ctx));
            let (_, nameless) = names(&ctx.run(screen(), |ctx| app.render_auth_ui(ctx)));
            wrong.extend(nameless.into_iter().map(|n| format!("{mode:?}: fără nume {n}")));
        }
        let _ = std::fs::remove_dir_all(dir);
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
/// When Ctrl is held but egui did not see it: the letters become what Ctrl+letter means.
fn fix_missed_ctrl(raw_input: &mut egui::RawInput, ctrl_down: bool, clipboard: impl Fn() -> Option<String>) {
    if !ctrl_down || raw_input.modifiers.ctrl {
        return;
    }
    let has_letters = raw_input.events.iter().any(|e| matches!(e, egui::Event::Text(_)));
    let has_keys = raw_input.events.iter().any(|e| matches!(e, egui::Event::Key { .. }));
    if !has_letters && !has_keys {
        return;
    }
    raw_input.modifiers.ctrl = true;
    raw_input.modifiers.command = true;
    let events = std::mem::take(&mut raw_input.events);
    for event in events {
        match event {
            egui::Event::Text(text) => match text.to_lowercase().as_str() {
                "v" => {
                    if let Some(contents) = clipboard() {
                        let contents = contents.replace("\r\n", "\n");
                        if !contents.is_empty() {
                            raw_input.events.push(egui::Event::Paste(contents));
                        }
                    }
                }
                "c" => raw_input.events.push(egui::Event::Copy),
                "x" => raw_input.events.push(egui::Event::Cut),
                // Other Ctrl+letters type nothing.
                _ => {}
            },
            egui::Event::Key { key, physical_key, pressed, repeat, mut modifiers } => {
                modifiers.ctrl = true;
                modifiers.command = true;
                raw_input.events.push(egui::Event::Key { key, physical_key, pressed, repeat, modifiers });
            }
            other => raw_input.events.push(other),
        }
    }
}

#[cfg(test)]
mod ctrl_tests {
    use super::{egui, fix_missed_ctrl};

    #[test]
    fn a_missed_ctrl_still_pastes() {
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::Key {
            key: egui::Key::V,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        });
        input.events.push(egui::Event::Text("v".into()));
        fix_missed_ctrl(&mut input, true, || Some("https://alcibiade.ro".into()));
        assert!(input.events.iter().any(|e| matches!(e, egui::Event::Paste(t) if t == "https://alcibiade.ro")));
        assert!(!input.events.iter().any(|e| matches!(e, egui::Event::Text(_))));

        // Ctrl not held: a "v" stays a "v".
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::Text("v".into()));
        fix_missed_ctrl(&mut input, false, || Some("x".into()));
        assert!(matches!(&input.events[0], egui::Event::Text(t) if t == "v"));
    }
}
