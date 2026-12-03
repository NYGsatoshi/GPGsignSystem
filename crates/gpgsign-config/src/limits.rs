use serde_json::{Map, Value};

use crate::{Result, shape};

pub(crate) struct Limit {
    pub(crate) name: &'static str,
    minimum: u64,
    maximum: u64,
    default: u64,
}

pub(crate) const LIMITS: &[Limit] = &[
    Limit {
        name: "commitsPerPlan",
        minimum: 1,
        maximum: 256,
        default: 128,
    },
    Limit {
        name: "refsPerRepository",
        minimum: 1,
        maximum: 8192,
        default: 1024,
    },
    Limit {
        name: "configBytes",
        minimum: 1024,
        maximum: 1048576,
        default: 1048576,
    },
    Limit {
        name: "planBytes",
        minimum: 4096,
        maximum: 16777216,
        default: 16777216,
    },
    Limit {
        name: "commitMessageBytes",
        minimum: 1024,
        maximum: 1048576,
        default: 1048576,
    },
    Limit {
        name: "stderrBytes",
        minimum: 1024,
        maximum: 1048576,
        default: 262144,
    },
    Limit {
        name: "diffPageBytes",
        minimum: 1024,
        maximum: 65536,
        default: 65536,
    },
    Limit {
        name: "diffPreviewBytes",
        minimum: 65536,
        maximum: 16777216,
        default: 4194304,
    },
    Limit {
        name: "ipcFrameBytes",
        minimum: 4096,
        maximum: 1048576,
        default: 1048576,
    },
    Limit {
        name: "cacheBytesPerRepository",
        minimum: 1073741824,
        maximum: 1099511627776,
        default: 21474836480,
    },
    Limit {
        name: "cacheBytesTotal",
        minimum: 1073741824,
        maximum: 1099511627776,
        default: 42949672960,
    },
    Limit {
        name: "minimumFreeDiskBytes",
        minimum: 1073741824,
        maximum: 1099511627776,
        default: 2147483648,
    },
    Limit {
        name: "fetchGrowthBytes",
        minimum: 1048576,
        maximum: 1099511627776,
        default: 4294967296,
    },
    Limit {
        name: "operationTimeoutSeconds",
        minimum: 1,
        maximum: 3600,
        default: 60,
    },
    Limit {
        name: "fetchTimeoutSeconds",
        minimum: 1,
        maximum: 7200,
        default: 600,
    },
    Limit {
        name: "publicationTimeoutSeconds",
        minimum: 1,
        maximum: 7200,
        default: 600,
    },
    Limit {
        name: "signingTimeoutSeconds",
        minimum: 1,
        maximum: 1800,
        default: 120,
    },
    Limit {
        name: "maxPendingJobsPerRepository",
        minimum: 1,
        maximum: 4096,
        default: 256,
    },
    Limit {
        name: "maxJsonDepth",
        minimum: 1,
        maximum: 32,
        default: 32,
    },
];

pub(crate) fn validate(value: &Value, complete: bool) -> Result<()> {
    let names: Vec<&str> = LIMITS.iter().map(|limit| limit.name).collect();
    let object = shape::object(value, &names, if complete { &names } else { &[] })?;
    for limit in LIMITS {
        if let Some(value) = object.get(limit.name) {
            shape::integer(value, limit.minimum, limit.maximum)?;
        }
    }
    Ok(())
}

pub(crate) fn defaults() -> Map<String, Value> {
    LIMITS
        .iter()
        .map(|limit| (limit.name.to_owned(), Value::from(limit.default)))
        .collect()
}

pub(crate) fn resolved(
    global: Option<&Value>,
    overrides: Option<&Value>,
) -> Result<Map<String, Value>> {
    let mut result = defaults();
    if let Some(global) = global {
        validate(global, false)?;
        result.extend(global.as_object().expect("validated limit object").clone());
    }
    relationships(&result)?;
    if let Some(overrides) = overrides {
        validate(overrides, false)?;
        for (name, value) in overrides.as_object().expect("validated limit object") {
            let inherited = result[name].as_u64().expect("validated inherited limit");
            let selected = value.as_u64().expect("validated limit");
            shape::require(
                if name == "minimumFreeDiskBytes" {
                    selected >= inherited
                } else {
                    selected <= inherited
                },
                "LIMIT_CEILING_EXCEEDED",
            )?;
            result.insert(name.clone(), value.clone());
        }
        relationships(&result)?;
    }
    Ok(result)
}

pub(crate) fn relationships(value: &Map<String, Value>) -> Result<()> {
    let number = |name: &str| value[name].as_u64().expect("complete validated limits");
    shape::require(
        number("cacheBytesPerRepository") <= number("cacheBytesTotal")
            && number("fetchGrowthBytes") <= number("cacheBytesPerRepository")
            && number("diffPageBytes") <= number("diffPreviewBytes"),
        "LIMITS_CONTRADICTION",
    )
}
