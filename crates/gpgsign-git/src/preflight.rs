//! Unsigned, plan-bound commit construction. No signer or approval capability.

use gpgsign_contracts::{CommitAction, ValidatedTransformDocument};

use crate::{GitError, GitLimits, Result};

// The caller cannot supply arbitrary environment names or command arguments.
// Do not derive Debug: metadata and message bytes need not appear in logs.
pub(crate) struct UnsignedPreflight {
    variables: [String; 6],
    expected_bytes: Vec<u8>,
}

impl UnsignedPreflight {
    pub(crate) fn new(
        transform: &ValidatedTransformDocument,
        limits: &GitLimits,
    ) -> Result<Self> {
        let document = transform.document();
        if document.action != CommitAction::Rebuild || document.parent_oids.len() != 1 {
            return Err(GitError::UnsupportedAdapter);
        }
        let author = std::str::from_utf8(document.output_author_b64.as_bytes())
            .map_err(|_| GitError::UnsupportedAdapter)?;
        let message = document.output_message_b64.as_bytes();
        if message.len() > limits.max_message_bytes {
            return Err(GitError::BudgetExceeded);
        }
        // Git may recode invalid UTF-8 messages; this diagnostic profile
        // deliberately does not claim lossless support for that input.
        if std::str::from_utf8(message).is_err() || message.contains(&0) {
            return Err(GitError::UnsupportedAdapter);
        }
        let (person_date, zone) = author
            .rsplit_once(' ')
            .ok_or(GitError::InvalidObject)?;
        let (person, timestamp) = person_date
            .rsplit_once(' ')
            .ok_or(GitError::InvalidObject)?;
        let (name, email) = person
            .split_once(" <")
            .ok_or(GitError::InvalidObject)?;
        let email = email.strip_suffix('>').ok_or(GitError::InvalidObject)?;
        let seconds = timestamp
            .parse::<i64>()
            .map_err(|_| GitError::UnsupportedAdapter)?;
        if seconds < 0
            || seconds.to_string() != timestamp
            || name.is_empty()
            || name.trim() != name
            || email.is_empty()
            || email.chars().any(char::is_whitespace)
            || name.chars().any(char::is_control)
            || email.chars().any(char::is_control)
        {
            return Err(GitError::UnsupportedAdapter);
        }
        let zone_bytes = zone.as_bytes();
        if zone_bytes.len() != 5
            || !b"+-".contains(&zone_bytes[0])
            || !zone_bytes[1..].iter().all(u8::is_ascii_digit)
        {
            return Err(GitError::InvalidObject);
        }
        let hour = (zone_bytes[1] - b'0') * 10 + zone_bytes[2] - b'0';
        let minute = (zone_bytes[3] - b'0') * 10 + zone_bytes[4] - b'0';
        if hour > 14 || minute >= 60 || (hour == 14 && minute != 0) {
            return Err(GitError::UnsupportedAdapter);
        }
        let mut expected_bytes = format!(
            "tree {}\nparent {}\nauthor {}\ncommitter {} <{}> {} {}\n\n",
            document.tree_oid.hex(),
            document.parent_oids[0].hex(),
            author,
            document.identity.name,
            document.identity.email,
            document.committer_time.as_u64(),
            document.committer_timezone,
        )
        .into_bytes();
        if expected_bytes
            .len()
            .checked_add(message.len())
            .is_none_or(|size| size > limits.max_commit_bytes)
        {
            return Err(GitError::BudgetExceeded);
        }
        expected_bytes.extend_from_slice(message);
        Ok(Self {
            variables: [
                name.to_owned(),
                email.to_owned(),
                format!("@{timestamp} {zone}"),
                document.identity.name.clone(),
                document.identity.email.clone(),
                format!(
                    "@{} {}",
                    document.committer_time.as_u64(),
                    document.committer_timezone,
                ),
            ],
            expected_bytes,
        })
    }

    pub(crate) fn environment(&self) -> [(&'static str, &str); 6] {
        [
            ("GIT_AUTHOR_NAME", &self.variables[0]),
            ("GIT_AUTHOR_EMAIL", &self.variables[1]),
            ("GIT_AUTHOR_DATE", &self.variables[2]),
            ("GIT_COMMITTER_NAME", &self.variables[3]),
            ("GIT_COMMITTER_EMAIL", &self.variables[4]),
            ("GIT_COMMITTER_DATE", &self.variables[5]),
        ]
    }

    pub(crate) fn expected_bytes(&self) -> &[u8] {
        &self.expected_bytes
    }
}
