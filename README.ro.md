<p align="center"><img src="crates/umbra-app/assets/umbra-256.png" width="128" alt="Umbra Vault"></p>

# Umbra Vault

Manager de parole pentru Windows. Toate conturile și notele tale secrete sunt păstrate în siguranță, într-un singur seif criptat, pe calculatorul tău. Umbra nu se conectează la internet, nu necesită crearea unui cont și nu folosește servere externe.

[English](README.md)

![Seiful, cu un cont deschis](pictures/account-ro.png)

## Ce poți face cu Umbra

- **Păstrează conturile și notele secrete** organizate în dosare, cu funcții de căutare și sortare.
- **Generează parole sigure**, fraze formate din cuvinte și nume de utilizator.
- **Importă datele existente** din Chrome, Edge și Brave (CSV), Firefox și KeePass (`.kdbx`).
- **Exportă datele** în format KeePass sau CSV.
- **Beneficiază de copii de rezervă automate**, create la deschiderea și închiderea seifului, pe care le poți restaura oricând.
- **Recuperează accesul la seif** folosind oricare două dintre cele trei coduri de recuperare, dacă uiți parola sau schimbi calculatorul.
- **Folosește Umbra în română sau engleză**, cu ajutorul ghidului inclus în aplicație.

| Generator | Protecții |
|---|---|
| ![Generator](pictures/generator-ro.png) | ![Protecții](pictures/protections-ro.png) |

## Instalare

1. Descarcă `Umbra-Vault-Free-Setup.exe` din secțiunea [Releases](../../releases).
2. Deschide programul de instalare, alege folderul în care dorești să instalezi Umbra și apasă „Instalează”.

Fișierul de instalare nu este semnat digital. Din acest motiv, Windows poate afișa un avertisment la deschidere.

Umbra poate fi instalată în folderul ales de tine, fără să fie nevoie de drepturi de administrator. Seiful și datele tale sunt păstrate în folderul `Date`, creat automat lângă aplicație. Dacă ai instalat Umbra din Microsoft Store, le găsești în `Documente\Umbra Vault`. Locul exact este afișat în aplicație, în Setări. Înainte de a muta sau șterge Umbra, asigură-te că ai salvat o copie a acestui folder, pentru a nu pierde datele.

## Cum îți protejează Umbra datele

- Cheia de criptare este obținută din parola ta principală folosind Argon2id.
- Datele din seif sunt protejate prin două straturi de criptare: AES-256-GCM, urmat de XChaCha20-Poly1305.
- Dacă folosești un calculator echipat cu cip TPM 2.0, seiful poate fi asociat acestuia. În acest caz, dacă îl copiezi pe un alt calculator, accesul se face cu ajutorul codurilor de recuperare, nu al parolei.
- Parola principală este introdusă pe un ecran Windows separat, pentru un plus de protecție.
- Fișierele importate sunt procesate separat, prin `umbra-importer.exe`, fără acces la rețea sau la celelalte fișiere ale tale.
- Parolele copiate sunt șterse automat din clipboard. În plus, seiful se blochează automat după intervalul de timp ales de tine, la apăsarea combinației Win+L și atunci când calculatorul intră în repaus.

Codul sursă este organizat în module dedicate: `crates/umbra-crypto` (formatul seifului și criptarea), `crates/umbra-win` (protecțiile Windows și integrarea cu cipul TPM), `crates/umbra-sandbox` (procesarea importurilor) și `crates/umbra-app` (interfața aplicației).

## Provocare: ce scrie în seif?

[`provocare.dat`](../../releases/download/v1.0.0/provocare.dat) este un seif Umbra adevărat, cu un singur cont. Spune-mi ce parolă are contul și cum ai aflat-o, în secțiunea [Issues](../../issues).

Primul care reușește va fi trecut aici, cu nume și prenume (sau cu porecla), drept **omul care mi-a stricat Crăciunul**.

Provocarea este doar despre acest fișier.

## Compilare din sursă

Pentru compilare ai nevoie de Windows 10 sau 11 (64 de biți), [Rust](https://rustup.rs) și [llvm-mingw](https://github.com/mstorsjo/llvm-mingw/releases) (arhiva `ucrt-x86_64`), cu folderul `bin` adăugat în variabila `PATH`.

```powershell
rustup target add x86_64-pc-windows-gnullvm
cargo build --release
cargo test --workspace
```

Fișierele executabile rezultate sunt `umbra.exe` și `umbra-importer.exe`, generate în `target\x86_64-pc-windows-gnullvm\release`. Cele două programe trebuie păstrate în același folder.

## Umbra Vault Pro

Umbra Vault Pro este o versiune separată, dezvoltată pe baza propriului cod sursă, care oferă funcționalități suplimentare: coduri 2FA, extensii pentru browser, fișiere atașate și mai multe tipuri de elemente. Pro poate deschide același seif folosit de versiunea Free, dacă ambele au versiunea 1.1.0 sau mai nouă. Lista completă a funcționalităților este disponibilă în Umbra, în secțiunea Info.

## Licență

[GNU General Public License, versiunea 3 sau mai nouă](LICENSE). Bibliotecile utilizate și licențele aferente sunt prezentate în [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
