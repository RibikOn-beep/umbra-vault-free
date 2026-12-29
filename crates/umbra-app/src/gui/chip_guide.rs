//! The guide's page about the TPM chip: turning it on, working with it and what to do when a
//! message appears. The warning about the recovery codes stands first: losing them can mean
//! losing the vault, and people take them for the password or leave them on the same computer.

use super::tools_menu::step_row;
use super::*;

enum Part {
    Heading(&'static str),
    Text(&'static str),
    Steps(&'static [&'static str]),
    /// A message and what to do about it; the first row is the heading.
    Table(&'static [(&'static str, &'static str)]),
}

/// The heading of the warning and its lines.
const WARNING: (&str, [&str; 4]) = (
    n!("IMPORTANT: codurile de recuperare"),
    [
        n!("Nu le păstra doar pe calculator. Dacă el se strică sau e furat, pierzi și codurile. Ține-le în afara lui, în locuri sigure și separate: pe hârtie sau pe un stick."),
        n!("Nu sunt parola principală. Parola o scrii la fiecare deschidere; codurile le folosești doar la nevoie, câte două din cele trei. Ai nevoie și de ea, și de ele."),
        n!("Dacă le pierzi, s-ar putea să nu mai poți intra în seif, iar Umbra nu ți le poate spune din nou. Cât seiful se deschide cu parola, fă altele: „Fă un set nou de coduri”."),
        n!("De fiecare dată când deschizi seiful cu codurile, primești trei coduri noi. Notează-le pe loc: cele vechi nu mai merg."),
    ],
);

const PARTS: &[Part] = &[
    Part::Text(n!("Pe scurt, seiful va putea fi deschis în mod obișnuit cu parola principală, dar anumite schimbări ale calculatorului pot necesita o confirmare suplimentară, folosind codurile de recuperare.")),
    Part::Heading(n!("Activezi protecția la crearea unui seif nou")),
    Part::Steps(&[
        n!("Apasă „Seif nou” și alege parola principală."),
        n!("Lasă bifată opțiunea „Leagă seiful de cipul TPM 2.0 al acestui calculator”."),
        n!("Apasă „Creează seiful și deschide-l”."),
        n!("Umbra îți va afișa trei coduri de recuperare. Salvează-le cu grijă, în locuri sigure, în afara calculatorului. Sunt esențiale dacă se schimbă configurația de securitate sau dacă vrei să muți seiful pe alt calculator. Codurile sunt afișate o singură dată."),
    ]),
    Part::Heading(n!("Activezi protecția pentru un seif existent")),
    Part::Text(n!("Dacă ai deja un seif creat, poți activa protecția TPM fără să creezi altul.")),
    Part::Steps(&[
        n!("În fereastra de deblocare, apasă „Recuperare cu codurile”."),
        n!("Introdu două dintre cele trei coduri de recuperare și apasă „Deschide cu codurile”."),
        n!("Alege dacă păstrezi parola principală actuală sau setezi una nouă."),
        n!("Lasă bifată opțiunea de legare la cipul TPM și salvează parola."),
        n!("Notează cele trei coduri noi afișate de Umbra. Acestea înlocuiesc codurile vechi, care nu vor mai putea fi folosite."),
    ]),
    Part::Heading(n!("Verifici dacă protecția este activă")),
    Part::Text(n!("Deschide secțiunea „Cip și recuperare”. Dacă în partea de sus apare mesajul „Format nou (v2), legat de cipul TPM”, înseamnă că seiful este protejat și asociat cipului calculatorului.")),
    Part::Heading(n!("Cum folosești seiful în mod obișnuit")),
    Part::Text(n!("Nu se schimbă nimic în rutina ta zilnică. Deschizi Umbra Vault și introduci parola principală, exact ca înainte.")),
    Part::Text(n!("Codurile de recuperare rămân păstrate pentru situațiile speciale. Nu trebuie să le introduci la fiecare deschidere.")),
    Part::Heading(n!("Înainte de o actualizare BIOS sau Secure Boot")),
    Part::Text(n!("Unele actualizări ale calculatorului pot modifica informațiile de securitate folosite de TPM. Pentru a evita problemele la următoarea deschidere a seifului:")),
    Part::Steps(&[
        n!("În Umbra Vault, apasă „Pregătește actualizarea…” și confirmă cu parola principală."),
        n!("Efectuează actualizarea în cel mult 7 zile."),
        n!("După actualizare, deschide seiful folosind parola principală."),
    ]),
    Part::Heading(n!("Dacă apare un mesaj de avertizare")),
    Part::Table(&[
        (n!("Mesajul afișat"), n!("Ce trebuie să faci")),
        (n!("Prea multe parole greșite"), n!("Așteaptă perioada indicată de Umbra sau folosește două coduri de recuperare.")),
        (n!("S-a schimbat pornirea calculatorului"), n!("Deschide seiful cu două coduri de recuperare și păstrează bifată legarea la TPM.")),
        (n!("Cipul nu recunoaște seiful"), n!("Folosește două coduri de recuperare și păstrează bifată legarea la TPM.")),
    ]),
    Part::Heading(n!("Muți seiful pe un alt calculator")),
    Part::Text(n!("Legarea la TPM este specifică fiecărui calculator. Dacă muți seiful, va trebui să îl asociezi cu cipul TPM al noului calculator.")),
    Part::Steps(&[
        n!("Copiază fișierul seifului pe calculatorul nou."),
        n!("Deschide Umbra Vault și alege recuperarea cu codurile."),
        n!("Introdu două coduri de recuperare."),
        n!("Lasă bifată opțiunea de legare la TPM, astfel încât seiful să fie asociat cu cipul noului calculator."),
    ]),
    Part::Heading(n!("Renunți la legarea de TPM")),
    Part::Text(n!("Dacă nu mai dorești ca seiful să fie asociat cipului TPM:")),
    Part::Steps(&[
        n!("Intră în fereastra de deblocare și alege „Recuperare cu codurile”."),
        n!("Introdu două coduri de recuperare."),
        n!("Alege parola principală pe care dorești să o folosești."),
        n!("Debifează opțiunea de legare la TPM și salvează."),
    ]),
    Part::Text(n!("Seiful va putea fi folosit fără această asociere.")),
];

/// The warning, in a box of its own that cannot be missed.
pub(super) fn warning(ui: &mut egui::Ui) {
    egui::Frame::none()
        .fill(egui::Color32::from_rgb(66, 38, 8))
        .stroke(egui::Stroke::new(2.0_f32, THEME_WARN))
        .rounding(10.0)
        .inner_margin(egui::Margin::symmetric(18.0, 14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(30.0, 28.0), egui::Sense::hover());
                let (c, r) = (rect.center(), 13.0);
                let corners = vec![c + egui::vec2(0.0, -r), c + egui::vec2(r, r * 0.8), c + egui::vec2(-r, r * 0.8)];
                ui.painter().add(egui::Shape::convex_polygon(corners, THEME_WARN, egui::Stroke::NONE));
                let ink = egui::FontId::proportional(18.0);
                ui.painter().text(c + egui::vec2(0.0, 2.0), egui::Align2::CENTER_CENTER, "!", ink, THEME_DEEP);
                ui.label(egui::RichText::new(show(WARNING.0)).size(19.0).strong().color(THEME_WARN));
            });
            for line in WARNING.1 {
                ui.add_space(7.0);
                ui.horizontal_top(|ui| {
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(20.0, 21.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 4.0, THEME_WARN);
                    ui.add(egui::Label::new(egui::RichText::new(show(line)).size(15.5).color(egui::Color32::WHITE)).wrap());
                });
            }
        });
    ui.add_space(14.0);
}

fn table(ui: &mut egui::Ui, rows: &[(&str, &str)]) {
    let left = (ui.available_width() * 0.38).min(260.0);
    for (i, (message, answer)) in rows.iter().enumerate() {
        let text = |t: &str, strong: bool| {
            let t = egui::RichText::new(show(t)).size(15.0);
            egui::Label::new(if strong { t.strong().color(egui::Color32::WHITE) } else { t }).wrap()
        };
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(left, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(left);
                ui.add(text(message, true));
            });
            ui.vertical(|ui| ui.add(text(answer, i == 0)));
        });
        ui.separator();
    }
}

pub(super) fn body(ui: &mut egui::Ui) {
    for part in PARTS {
        match part {
            Part::Heading(text) => guide::heading(ui, text),
            Part::Text(text) => {
                ui.add(egui::Label::new(egui::RichText::new(show(text)).size(15.0)).wrap());
                ui.add_space(6.0);
            }
            Part::Steps(steps) => steps.iter().enumerate().for_each(|(i, step)| step_row(ui, i + 1, show(step))),
            Part::Table(rows) => table(ui, rows),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names in quotes are the ones on the screens: a renamed button must be renamed here.
    #[test]
    fn the_names_in_the_chip_guide_are_on_the_screens() {
        let mut texts: Vec<&str> = WARNING.1.to_vec();
        for part in PARTS {
            match part {
                Part::Heading(t) | Part::Text(t) => texts.push(t),
                Part::Steps(steps) => texts.extend(*steps),
                Part::Table(rows) => texts.extend(rows.iter().flat_map(|(a, b)| [a, b])),
            }
        }
        let screens = concat!(include_str!("mod.rs"), include_str!("security_views.rs"), include_str!("file_menu.rs"));
        let mut names = 0;
        for name in texts.iter().flat_map(|t| t.split('„').skip(1)).map(|t| t.split('”').next().unwrap()) {
            assert!(screens.contains(&format!("\"{name}\"")), "no screen has „{name}”");
            names += 1;
        }
        assert!(names >= 9, "only {names} names");
    }

    /// The warning is drawn on the page of the chip, before anything else on it, and says the
    /// two things people get wrong.
    #[test]
    fn the_warning_about_the_codes_comes_first() {
        let ctx = egui::Context::default();
        let out = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, guide::chip_page_for_tests);
        });
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        let at = |needle: &str| texts.iter().position(|t| t.contains(needle)).unwrap_or_else(|| panic!("missing: {needle}"));
        let title = at("IMPORTANT: codurile de recuperare");
        assert!(title <= 1, "{:?}", &texts[..3]);
        assert!(at("Nu le păstra doar pe calculator") < at("TPM 2.0 este un cip"));
        assert!(at("Nu sunt parola principală") < at("TPM 2.0 este un cip"));
    }
}
