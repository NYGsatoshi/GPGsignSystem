use std::path::Path;

use crate::{GitError, Result};

/// Serialize a filesystem path for Git without changing the stored OS path.
pub(crate) fn git_path(path: &Path) -> Result<String> {
    let value = path.to_str().ok_or(GitError::InvalidInput)?;
    if !path.is_absolute() || value.len() > 4096 || value.chars().any(char::is_control) {
        return Err(GitError::InvalidInput);
    }
    #[cfg(windows)]
    let value = windows_git_path(value)?;
    Ok(value.to_owned())
}

/// Only unambiguous drive-letter spellings are admitted. Validate the original
/// lexical components before dropping a verbatim prefix; Path::components can
/// otherwise hide dot segments or repeated separators in ordinary paths.
#[cfg(any(windows, test))]
fn windows_git_path(value: &str) -> Result<&str> {
    let plain = value.strip_prefix(r"\\?\").unwrap_or(value);
    let bytes = plain.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
        || plain.encode_utf16().count() > 247
    {
        return Err(GitError::InvalidInput);
    }
    if plain.len() == 3 {
        return Ok(plain);
    }
    for component in plain[3..].split('\\') {
        if component.is_empty()
            || component.ends_with([' ', '.'])
            || component.chars().any(|character| {
                character.is_control()
                    || matches!(
                        character,
                        '<' | '>' | ':' | '"' | '/' | '|' | '?' | '*' | ';'
                    )
            })
            || reserved_device(component)
        {
            return Err(GitError::InvalidInput);
        }
    }
    Ok(plain)
}

#[cfg(any(windows, test))]
fn reserved_device(component: &str) -> bool {
    // Device recognition precedes every extension, including multiple dots;
    // spaces/dots before the extension do not make the basename safe.
    let base = component
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    if matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    ["COM", "LPT"].into_iter().any(|prefix| {
        base.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_windows_drive_spellings_preserve_the_path_bytes() {
        for plain in [
            r"C:\",
            r"c:\Program Files\Git\cmd\git.exe",
            r"D:\private data\日本語\🙂\objects.git",
            r"Z:\.private\COM10\LPT10\console.txt",
        ] {
            assert_eq!(windows_git_path(plain).unwrap(), plain);
            assert_eq!(windows_git_path(&format!(r"\\?\{plain}")).unwrap(), plain);
        }
    }

    #[test]
    fn windows_namespaces_and_relative_spellings_fail_closed() {
        for path in [
            r"\\server\share\store",
            r"\\?\UNC\server\share\store",
            r"\\.\C:\store",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\store",
            r"\\?\Volume{1234}\store",
            r"\??\C:\store",
            r"C:store",
            r"\store",
            r"store",
            r"C:/store",
            r"\\?\C:/store",
            r"\\?\C:store",
            r"1:\store",
            r"\\?\1:\store",
        ] {
            assert_eq!(
                windows_git_path(path).unwrap_err(),
                GitError::InvalidInput,
                "{path}"
            );
        }
    }

    #[test]
    fn ambiguous_windows_components_fail_before_prefix_removal() {
        for component in [
            ".",
            "..",
            "trailing.",
            "trailing ",
            "NUL",
            "nul.tar.gz",
            "CON.txt",
            "con .txt",
            "con..txt",
            "AUX",
            "PrN.file",
            "CONIN$",
            "conout$ .xyz",
            "COM0",
            "LPT0",
            "COM9.txt",
            "LPT9",
            "COM¹",
            "COM².txt",
            "LPT³.tar.gz",
            "file:stream",
            "file<name",
            "file>name",
            "file\"name",
            "file|name",
            "file?name",
            "file*name",
            "file/name",
            "file;name",
            "file\u{0}",
            "file\u{1f}",
            "file\u{7f}",
        ] {
            for prefix in [r"C:\private", r"\\?\C:\private"] {
                let path = format!(r"{prefix}\{component}\store");
                assert_eq!(
                    windows_git_path(&path).unwrap_err(),
                    GitError::InvalidInput,
                    "{path:?}"
                );
            }
        }
        for path in [
            r"C:\private\\store",
            r"\\?\C:\private\\store",
            r"C:\private\",
            r"\\?\C:\private\",
        ] {
            assert_eq!(
                windows_git_path(path).unwrap_err(),
                GitError::InvalidInput,
                "{path}"
            );
        }
    }

    #[test]
    fn windows_path_limit_counts_utf16_units() {
        let accepted = format!(r"C:\{}", "a".repeat(244));
        assert_eq!(windows_git_path(&accepted).unwrap(), accepted);
        assert_eq!(
            windows_git_path(&format!(r"\\?\{accepted}")).unwrap(),
            accepted
        );
        assert_eq!(
            windows_git_path(&format!("{accepted}a")).unwrap_err(),
            GitError::InvalidInput
        );
        let unicode = format!(r"C:\{}", "🙂".repeat(122));
        assert_eq!(windows_git_path(&unicode).unwrap(), unicode);
        assert_eq!(
            windows_git_path(&format!("{unicode}a")).unwrap_err(),
            GitError::InvalidInput
        );
    }

    #[cfg(windows)]
    #[test]
    fn rendered_canonical_windows_path_reopens_the_same_file() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("synthetic unicode 日本語.txt");
        std::fs::write(&file, b"synthetic").unwrap();
        let canonical = std::fs::canonicalize(&file).unwrap();
        let rendered = git_path(&canonical).unwrap();
        assert!(!rendered.starts_with(r"\\"));
        assert_eq!(std::fs::canonicalize(&rendered).unwrap(), canonical);
        assert_eq!(std::fs::read(&rendered).unwrap(), b"synthetic");
    }
}
