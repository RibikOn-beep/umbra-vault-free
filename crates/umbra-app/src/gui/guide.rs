//! "Info": how each tool works. One box with the list of the tools on the left, in the order of
//! the menus, and the chosen one on the right: what it does, how it is done step by step, and
//! what is good to know. Opened from the tool's own screen or from the "i" at the end of the
//! tools row.

use super::*;
use super::boxes::dim_behind;
use super::tools_menu::step_row;

/// One tool in the guide. The names of buttons in the texts are the ones on the screen.
struct Page {
    /// The screen it explains; "Import și export" and "Umbra Vault Pro" have none of their own.
    tab: Option<NavTab>,
    menu: Option<MenuGroup>,
    icon: Icon,
    title: &'static str,
    what: &'static str,
    /// Steps under a heading, numbered from 1 under each.
    how: &'static [(&'static str, &'static [&'static str])],
    good: &'static [&'static str],
}

const PAGES: [Page; 9] = [
    Page {
        tab: Some(NavTab::Vault),
        menu: Some(MenuGroup::File),
        icon: Icon::Vault,
        title: n!("Seiful și elementele"),
        what: n!("Seiful e un singur fișier criptat. În el stau elementele: conturi și note secrete. Le așezi în dosare și le găsești cu „Căutare”."),
        how: &[
            (n!("Adaugi un cont"), &[
                n!("În meniul Fișier, apasă „Element nou”. La „Tip” alegi între cont și notă secretă."),
                n!("Completează titlul, utilizatorul și parola. „Generează” face o parolă nouă."),
                n!("La „Adresă” pune adresa site-ului, ca să-l poți deschide din Umbra."),
                n!("Alege dosarul și apasă „Salvează”."),
            ]),
            (n!("Folosești un cont"), &[
                n!("Apasă pe el în listă: se deschide caseta lui."),
                n!("„Copiază” pune utilizatorul sau parola în clipboard, apoi le lipești cu Ctrl+V."),
                n!("Mai repede, din taste: Ctrl+B copiază utilizatorul, Ctrl+C parola."),
            ]),
            (n!("Faci ordine în dosare"), &[
                n!("Deasupra listei din stânga sunt două butoane: unul face un dosar nou, celălalt șterge dosarul ales."),
                n!("Un element se mută din caseta lui, de la „Dosar”."),
            ]),
        ],
        good: &[
            n!("„Seif nou” face un seif separat, cu parola lui. „Recente” trece de la un seif la altul."),
            n!("Dosarul ales în stânga are un creion: cu el îl redenumești."),
            n!("Când schimbi parola unui cont, cea veche rămâne păstrată în seif, criptată. Se vede în Pro."),
        ],
    },
    Page {
        tab: None,
        menu: Some(MenuGroup::File),
        icon: Icon::Import,
        title: n!("Import și export"),
        what: n!("Importul aduce în Umbra parolele din alt program sau din browser. Exportul le scoate din Umbra într-un fișier."),
        how: &[
            (n!("Aduci parolele din Chrome, Edge sau Brave"), &[
                n!("În browser, deschide setările de parole și alege „Exportă parolele”. Se salvează un fișier CSV."),
                n!("În Umbra, la Fișier, apasă „Import”, apoi „Alege CSV/XML”."),
                n!("Apasă „Importă CSV”."),
                n!("Șterge fișierul CSV și golește Coșul de reciclare: în el parolele sunt necriptate."),
            ]),
            (n!("Le aduci din Firefox"), &[
                n!("La Fișier, apasă „Import”, apoi „Importă din Firefox”. Umbra citește direct profilul Firefox, fără fișier CSV."),
            ]),
            (n!("Le aduci din KeePass"), &[
                n!("La Fișier, apasă „Import”, apoi „Alege .kdbx”."),
                n!("Scrie parola fișierului KeePass și, dacă are, alege fișierul-cheie. Apoi apasă „Importă KDBX”."),
            ]),
            (n!("Le scoți din Umbra"), &[
                n!("Apasă „Export” și alege KeePass sau CSV."),
                n!("Dacă ai coduri 2FA, bifează când pleacă și ele. Apoi scrie din nou parola principală."),
            ]),
        ],
        good: &[
            n!("Fișierul KeePass e criptat cu o parolă aleasă de tine. Fișierul CSV conține parolele la vedere."),
        ],
    },
    Page {
        tab: Some(NavTab::Generator),
        menu: Some(MenuGroup::Passwords),
        icon: Icon::Generator,
        title: n!("Generator"),
        what: n!("Face parole, fraze din cuvinte și nume de utilizator la întâmplare, câte una nouă pentru fiecare site."),
        how: &[
            (n!("Faci o parolă"), &[
                n!("Alege felul: „Parolă”, „Frază din cuvinte” sau „Nume de utilizator”."),
                n!("Alege lungimea și ce conține. Sub parolă vezi cât i-ar lua unui calculator rapid s-o ghicească."),
                n!("„Generează din nou” face alta, până îți place."),
                n!("„Copiază” o pune în clipboard. „Folosește într-un element nou” deschide direct un cont nou cu ea."),
            ]),
        ],
        good: &[
            n!("O frază din cuvinte se ține minte și se tastează mai ușor. E potrivită pentru parola principală."),
            n!("Pentru un site care refuză unele semne, scoate semnele din parolă și mărește-i lungimea."),
        ],
    },
    Page {
        tab: Some(NavTab::MasterPassword),
        menu: Some(MenuGroup::Security),
        icon: Icon::MasterKey,
        title: n!("Parola principală"),
        what: n!("E parola cu care deschizi seiful. De aici o schimbi."),
        how: &[
            (n!("O schimbi"), &[
                n!("Apasă „Schimbă parola”."),
                n!("Scrie parola de acum, apoi pe cea nouă, de două ori."),
                n!("Blochează seiful și deschide-l cu parola nouă, ca să fii sigur că o știi."),
            ]),
        ],
        good: &[
            n!("Umbra nu îți poate spune parola principală. Dacă o uiți, seiful se deschide cu două coduri de recuperare."),
            n!("Codurile de recuperare rămân aceleași după schimbare."),
            n!("Copiile de rezervă făcute înainte se deschid cu parola veche."),
        ],
    },
    Page {
        tab: Some(NavTab::Chip),
        menu: Some(MenuGroup::Security),
        icon: Icon::Chip,
        title: n!("Cip și recuperare"),
        what: n!("TPM 2.0 este un cip de securitate integrat în multe calculatoare moderne. Umbra Vault îl poate folosi pentru a lega seiful de calculatorul tău, adăugând un nivel suplimentar de protecție."),
        how: &[
            (n!("Deschizi seiful cu codurile"), &[
                n!("În fereastra de deblocare, apasă „Recuperare cu codurile”."),
                n!("Lipește două dintre cele trei coduri, în orice ordine."),
                n!("Apasă „Deschide cu codurile” și alege parola principală. Umbra îți dă un set nou de coduri: notează-le."),
            ]),
            (n!("Faci coduri noi"), &[
                n!("Apasă „Fă un set nou de coduri”. Cele vechi nu mai funcționează după aceea."),
                n!("Notează fiecare cod și ține-le în locuri diferite, nu în calculator."),
            ]),
        ],
        good: &[
            n!("Un singur cod nu deschide nimic. Oricare două deschid seiful, deci nu le ține pe toate la un loc."),
            n!("Codurile sunt necesare când se schimbă calculatorul sau placa de bază."),
        ],
    },
    Page {
        tab: Some(NavTab::Backups),
        menu: Some(MenuGroup::Security),
        icon: Icon::Backups,
        title: n!("Copii de rezervă"),
        what: n!("Umbra face singură copii ale seifului: una când îl deschizi după mai mult de o zi și una la închidere, dacă ai schimbat ceva. Cu ele te întorci la o stare mai veche."),
        how: &[
            (n!("Te întorci la o copie"), &[
                n!("Alege copia după dată și apasă „Restaurează…”, apoi confirmă."),
                n!("Seiful se blochează. Îl deschizi cu parola pe care o avea în ziua copiei."),
            ]),
        ],
        good: &[
            n!("Starea de dinaintea restaurării e păstrată și ea ca o copie, deci te poți întoarce."),
            n!("Copiile stau lângă seif, pe același disc. Pune din când în când una și în alt loc: „Deschide dosarul” te duce la ele."),
            n!("O copie dusă pe alt calculator se deschide cu codurile de recuperare."),
        ],
    },
    Page {
        tab: Some(NavTab::Security),
        menu: Some(MenuGroup::Security),
        icon: Icon::Protections,
        title: n!("Protecții"),
        what: n!("Arată ce protecții ale programului sunt active acum. Același număr apare mereu jos, în stânga ferestrei."),
        how: &[
            (n!("Citești lista"), &[
                n!("Vezi care e pornită și care nu. Sub fiecare scrie ce face."),
                n!("Dacă la una apare „Pornește din Setări”, apasă și pornește-o de acolo."),
            ]),
        ],
        good: &[
            n!("Numărul de jos e galben când una dintre protecții nu e activă."),
        ],
    },
    Page {
        tab: Some(NavTab::Settings),
        menu: None,
        icon: Icon::Settings,
        title: n!("Setări"),
        what: n!("Aici alegi cum se poartă Umbra: când se blochează, cum tastezi parola și unde îi stau datele."),
        how: &[
            (n!("Schimbi limba"), &[
                n!("La „Limba”, alege româna sau engleza. Poți și din fereastra de deblocare, din colțul din dreapta jos."),
            ]),
            (n!("Muți datele"), &[
                n!("La „Datele tale” vezi unde sunt seiful și folderul „Date”."),
                n!("„Alege alt loc pentru Date” le mută acolo unde vrei."),
            ]),
            (n!("Renunți la Umbra pe calculatorul acesta"), &[
                n!("Copiază folderul „Date” în alt loc: acolo e seiful."),
                n!("Închide Umbra și șterge folderul programului."),
            ]),
        ],
        good: &[
            n!("O parolă copiată se șterge singură din clipboard. Timpul îl alegi la „Golirea clipboardului”."),
            n!("„Blocarea automată” închide seiful după timpul ales, dacă nu faci nimic."),
        ],
    },
    Page {
        tab: None,
        menu: None,
        icon: Icon::Info,
        title: "Umbra Vault Pro",
        what: n!("Pro are tot ce are Umbra Vault și uneltele de mai jos. Seiful e același: îl deschizi în Pro cu parola ta, fără nicio mutare."),
        how: &[],
        good: &[
            n!("Coduri 2FA, calculate în seif, lângă cont."),
            n!("Extensie pentru Firefox, Chrome, Edge și Brave, plus completare din taste în orice fereastră."),
            n!("Carduri, conturi bancare, acte, rețele Wi-Fi și servere, fiecare cu câmpurile lui."),
            n!("Fișiere atașate la elemente și fișiere criptate separat, cu parolă."),
            n!("Parolele de pe stick: le iei cu tine și le folosești pe orice calculator cu Windows."),
            n!("Un stick USB ca a doua cheie a seifului."),
            n!("Auditul parolelor, verificarea celor compromise și istoricul fiecărui cont."),
            n!("Copii de rezervă scrise și în al doilea loc: alt disc, un stick sau un folder sincronizat."),
            n!("Ștergere sigură a fișierelor, tipărire și salvare ca PDF."),
        ],
    },
];

/// The guide while it is open: the tool shown.
pub(super) struct Guide {
    page: usize,
}

fn page_of(tab: NavTab) -> usize {
    PAGES.iter().position(|p| p.tab == Some(tab)).unwrap_or(0)
}

/// A heading inside the page, in cyan.
pub(super) fn heading(ui: &mut egui::Ui, text: &str) {
    ui.add_space(10.0);
    ui.label(egui::RichText::new(show(text)).size(16.5).strong().color(THEME_CYAN));
    ui.add_space(6.0);
}

fn show_page(ui: &mut egui::Ui, page: &Page) {
    // Text to be read, not a label: brighter than the usual grey.
    ui.visuals_mut().override_text_color = Some(egui::Color32::from_rgb(208, 216, 226));
    let chip = page.tab == Some(NavTab::Chip);
    if chip {
        chip_guide::warning(ui);
    }
    ui.add(egui::Label::new(egui::RichText::new(show(page.what)).size(15.5).color(egui::Color32::WHITE)).wrap());
    if chip {
        ui.add_space(6.0);
        chip_guide::body(ui);
    }
    for (title, steps) in page.how {
        heading(ui, title);
        for (i, step) in steps.iter().enumerate() {
            step_row(ui, i + 1, show(step));
        }
    }
    heading(ui, if page.how.is_empty() { t!("În plus în Pro") } else { t!("Bine de știut") });
    for line in page.good {
        ui.horizontal_top(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(28.0, 20.0), egui::Sense::hover());
            ui.painter().circle_filled(rect.center(), 3.5, THEME_CYAN);
            ui.add(egui::Label::new(egui::RichText::new(show(line)).size(15.0)).wrap());
        });
        ui.add_space(6.0);
    }
}

#[cfg(test)]
pub(super) fn chip_page_for_tests(ui: &mut egui::Ui) {
    show_page(ui, &PAGES[page_of(NavTab::Chip)]);
}

impl UmbraGuiApp {
    /// The menu a screen belongs to; "Setări" stands in every menu.
    pub(super) fn menu_of(tab: NavTab) -> Option<MenuGroup> {
        PAGES[page_of(tab)].menu
    }

    /// Opens the guide at the tool on the screen.
    pub(super) fn open_guide(&mut self) {
        self.guide = Some(Guide { page: page_of(self.active_tab) });
    }

    /// One row of the list on the left: the tool's icon and name.
    fn guide_row(&self, ui: &mut egui::Ui, page: &Page, chosen: bool) -> bool {
        let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 29.0), egui::Sense::click());
        let response = named(response, show(page.title));
        if chosen {
            ui.painter().rect_filled(rect, 6.0, egui::Color32::from_rgb(0, 92, 128));
        } else if response.hovered() {
            ui.painter().rect_filled(rect, 6.0, egui::Color32::from_rgb(28, 40, 54));
        }
        if let Some(texture) = self.icon_texture(page.icon) {
            let at = egui::Rect::from_center_size(rect.left_center() + egui::vec2(18.0, 0.0), egui::vec2(19.0, 19.0));
            egui::Image::new(texture).paint_at(ui, at);
        }
        let ink = if chosen { egui::Color32::WHITE } else { ui.visuals().text_color() };
        let at = rect.left_center() + egui::vec2(36.0, 0.0);
        ui.painter().text(at, egui::Align2::LEFT_CENTER, show(page.title), egui::FontId::proportional(14.5), ink);
        response.clicked()
    }

    pub(super) fn guide_window(&mut self, ctx: &egui::Context) {
        let Some(mut guide) = self.guide.take() else { return };
        const LIST: f32 = 206.0;
        dim_behind(ctx, "guide");
        let screen = ctx.screen_rect();
        let size = egui::vec2((screen.width() - 90.0).min(980.0), (screen.height() - 110.0).min(720.0));
        let page = &PAGES[guide.page];
        let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut go = None;
        let mut next = guide.page;
        egui::Area::new(egui::Id::new("guide"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ctx, |ui| {
                card_frame().fill(egui::Color32::from_rgb(20, 27, 38)).show(ui, |ui| {
                    ui.set_width(size.x);
                    close |= close_x(ui);
                    ui.horizontal_top(|ui| {
                        ui.set_height(size.y);
                        ui.allocate_ui_with_layout(egui::vec2(LIST, size.y), egui::Layout::top_down(egui::Align::Min), |ui| {
                            ui.set_width(LIST);
                            ui.label(egui::RichText::new(t!("Cum funcționează")).size(19.0).strong());
                            ui.add_space(4.0);
                            egui::ScrollArea::vertical().id_salt("guide_list").auto_shrink([false, false]).show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                for group in [Some(MenuGroup::File), Some(MenuGroup::Passwords), Some(MenuGroup::Security), None] {
                                    ui.add_space(7.0);
                                    if let Some(group) = group {
                                        card_label(ui, group.name());
                                    }
                                    for (i, p) in PAGES.iter().enumerate().filter(|(_, p)| p.menu == group) {
                                        if self.guide_row(ui, p, i == guide.page) {
                                            next = i;
                                        }
                                    }
                                }
                            });
                        });
                        ui.separator();
                        ui.add_space(6.0);
                        ui.vertical(|ui| {
                            paint_watermark(ui, self.logo.as_ref());
                            ui.horizontal(|ui| {
                                if let Some(texture) = self.icon_texture(page.icon) {
                                    ui.add(egui::Image::new(texture).fit_to_exact_size(egui::vec2(30.0, 30.0)));
                                }
                                ui.label(egui::RichText::new(show(page.title)).size(22.0).strong().color(egui::Color32::WHITE));
                            });
                            ui.add_space(6.0);
                            egui::ScrollArea::vertical()
                                .id_salt(("guide_page", guide.page))
                                .auto_shrink([false, false])
                                .max_height(ui.available_height() - 58.0)
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width() - 14.0);
                                    show_page(ui, page);
                                });
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 14.0;
                                let button = |text: &str| egui::RichText::new(text).size(16.0).strong();
                                let wide = egui::vec2(210.0, 42.0);
                                if let Some(tab) = page.tab.filter(|t| *t != self.active_tab) {
                                    let open = egui::Button::new(button(t!("Mergi acolo")).color(THEME_DEEP)).fill(THEME_CYAN);
                                    if ui.add(open.rounding(8.0).min_size(wide)).clicked() {
                                        go = Some(tab);
                                    }
                                }
                                close |= ui.add(egui::Button::new(button(t!("Închide"))).rounding(8.0).min_size(wide)).clicked();
                            });
                        });
                    });
                });
            });
        guide.page = next;
        if let Some(tab) = go {
            self.set_tab(tab);
            self.menu = page.menu.unwrap_or(self.menu);
        } else if !close {
            self.guide = Some(guide);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_screen_has_its_page() {
        for tab in [
            NavTab::Vault, NavTab::Generator, NavTab::MasterPassword, NavTab::Chip, NavTab::Backups, NavTab::Security,
            NavTab::Settings,
        ] {
            assert_eq!(PAGES.iter().filter(|p| p.tab == Some(tab)).count(), 1);
        }
        for page in &PAGES {
            assert!(!page.what.is_empty() && !page.good.is_empty(), "{}", page.title);
            // The font has no arrow: it would show as a box.
            assert!(!page.how.iter().any(|(_, steps)| steps.iter().any(|s| s.contains('→'))), "{}", page.title);
            assert!(page.how.iter().all(|(title, steps)| !title.is_empty() && !steps.is_empty()));
        }
    }
}
