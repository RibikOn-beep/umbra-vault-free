<p align="center"><img src="crates/umbra-app/assets/umbra-256.png" width="128" alt="Umbra Vault"></p>

# Umbra Vault

A password manager for Windows. All your accounts and secret notes are kept safe in a single encrypted vault, on your own computer. Umbra does not connect to the internet, does not require an account and uses no external servers.

[Română](README.ro.md)

![The vault, with an account open](pictures/account-en.png)

## What you can do with Umbra

- **Keep your accounts and secret notes** organized in folders, with search and sorting.
- **Generate secure passwords**, word phrases and user names.
- **Import your existing data** from Chrome, Edge and Brave (CSV), Firefox and KeePass (`.kdbx`).
- **Export your data** to KeePass or CSV.
- **Get automatic backups**, made when the vault is opened and closed, which you can restore at any time.
- **Recover access to the vault** with any two of the three recovery codes, if you forget the password or change the computer.
- **Use Umbra in English or Romanian**, with the help of the guide included in the application.

| Generator | Protections |
|---|---|
| ![Generator](pictures/generator-en.png) | ![Protections](pictures/protections-en.png) |

## Installation

1. Download `Umbra-Vault-Free-Setup.exe` from the [Releases](../../releases) section.
2. Open the installer, choose the folder where you want to install Umbra and press “Install”.

The installer is not digitally signed. For this reason, Windows may show a warning when you open it.

Umbra can be installed in the folder you choose, without administrator rights. Your vault and data are kept in the `Date` folder, created automatically next to the application. If you installed Umbra from the Microsoft Store, they are in `Documents\Umbra Vault`. The exact place is shown in the application, in Settings. Before you move or delete Umbra, make sure you have saved a copy of this folder, so that you do not lose your data.

## How Umbra protects your data

- The encryption key is derived from your master password using Argon2id.
- The data in the vault is protected by two layers of encryption: AES-256-GCM, followed by XChaCha20-Poly1305.
- If your computer has a TPM 2.0 chip, the vault can be bound to it. In that case, if you copy the vault to another computer, it is opened with the recovery codes, not with the password.
- The master password is entered on a separate Windows desktop, for added protection.
- Imported files are processed separately, by `umbra-importer.exe`, with no access to the network or to your other files.
- Copied passwords are cleared from the clipboard automatically. The vault also locks automatically after the time you choose, when you press Win+L and when the computer goes to sleep.

The source code is organized in dedicated modules: `crates/umbra-crypto` (vault format and encryption), `crates/umbra-win` (Windows protections and TPM integration), `crates/umbra-sandbox` (import processing) and `crates/umbra-app` (the application interface).

## Challenge: what is in the vault?

[`provocare.dat`](../../releases/download/v1.0.0/provocare.dat) is a real Umbra vault with a single account. Tell me the password of that account and how you found it, in the [Issues](../../issues) section.

The first to succeed will be listed here, by full name (or nickname), as **the person who ruined my Christmas**.

The challenge is only about this file.

## Building from source

To build Umbra you need Windows 10 or 11 (64-bit), [Rust](https://rustup.rs) and [llvm-mingw](https://github.com/mstorsjo/llvm-mingw/releases) (the `ucrt-x86_64` archive), with its `bin` folder added to the `PATH` variable.

```powershell
rustup target add x86_64-pc-windows-gnullvm
cargo build --release
cargo test --workspace
```

The resulting programs are `umbra.exe` and `umbra-importer.exe`, in `target\x86_64-pc-windows-gnullvm\release`. The two programs must be kept in the same folder.

## Umbra Vault Pro

Umbra Vault Pro is a separate version, built from its own source code, with additional features: 2FA codes, browser extensions, attached files and more kinds of items. Pro can open the same vault used by the Free version, if both are version 1.1.0 or newer. The full list of features is available in Umbra, in the Info section.

## License

[GNU General Public License, version 3 or later](LICENSE). The libraries used and their licenses are listed in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
