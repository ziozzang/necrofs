//! Schemas for the public JSON reports and the version-one plugin message format.
use crate::error::{Error, Result};
use serde_json::{Value, json};

fn object(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object","properties":properties,"required":required})
}
fn array(items: Value) -> Value {
    json!({"type":"array","items":items})
}
fn candidate() -> Value {
    let optional_number = json!({"type":["integer","null"]});
    let bytes = json!({"type":"integer","minimum":0});
    let string = json!({"type":"string"});
    let hash = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    object(
        json!({
            "ino":optional_number,"generation":optional_number,"uid":optional_number,"mtime":optional_number,
            "atime":optional_number,"ctime":optional_number,"crtime":optional_number,
            "deleted_at":optional_number,"deleted_seq":optional_number,"commit_time":optional_number,
            "path":string,"name":string,"size":bytes,"kind":string,"trusted":{"type":"boolean"},
            "engine":{"enum":["live","journal","orphan","carve","auxiliary","directory","snapshot","checkpoint","mft"]},
            "status":{"enum":["LIVE","VERIFIED","UNVERIFIED","PARTIAL","TRIMMED_SUSPECT"]},
            "orphan_map":object(json!({"map_block":bytes,"journal_seq":optional_number,
                "logical_start":bytes,"assumed_prefix_blocks":bytes}),
                &["map_block","journal_seq","logical_start"]),
            "name_status":{"enum":["verified","estimated","fallback"]},
            "name_hypotheses":array(object(json!({"name":string,"tier":{"type":"integer","minimum":1,"maximum":7},
                "weight":{"type":"number","minimum":0,"maximum":1},"source":string}), &["name","tier","weight","source"])),
            "confidence":string,"flags":array(string.clone()),"name_evidence":array(string.clone()),
            "free_block_ratio":{"type":"number","minimum":0,"maximum":1},
            "content_sha256":hash,
            "content_sha1":json!({"type":["string","null"],"pattern":"^[0-9a-f]{40}$"}),
            "content_md5":json!({"type":["string","null"],"pattern":"^[0-9a-f]{32}$"}),
            "entropy":json!({"type":["number","null"],"minimum":0,"maximum":8}),
            "mime":json!({"type":["string","null"]}),
            "runs":array(object(json!({"logical":bytes,"physical":bytes,"length":bytes,
                "unwritten":{"type":"boolean"}}),&["logical","physical","length","unwritten"])),
            "damaged_ranges":array(json!({"type":"array","items":bytes,"minItems":2,"maxItems":2})),
            "size_known":{"type":"boolean"},"size_exact":{"type":"boolean"},"ok":{"type":"boolean"},"output":string
        }),
        &[
            "path",
            "name",
            "size",
            "kind",
            "engine",
            "status",
            "content_sha256",
            "runs",
            "damaged_ranges",
        ],
    )
}

pub(crate) fn get(name: &str) -> Result<Value> {
    let string = json!({"type":"string"});
    let strings = array(string.clone());
    let integer = json!({"type":"integer"});
    let mut schema = match name {
        "inspect" => object(
            json!({"source_kind":{"enum":["ImageFile","BlockDevice","MountedPath"]},
            "block_size":integer,"block_count":integer,"mounted":{"type":"boolean"},"mounted_rw":{"type":"boolean"},
            "needs_recovery":{"type":"boolean"},"features":strings,"warnings":strings,
            "bad_ranges":array(object(json!({"offset":integer,"length":integer}),&["offset","length"]))}),
            &[
                "source_kind",
                "block_size",
                "block_count",
                "mounted",
                "mounted_rw",
                "features",
                "warnings",
                "bad_ranges",
            ],
        ),
        "plan" => object(
            json!({"schema":{"const":1},"needs_recovery":{"type":"boolean"},"warnings":strings,
            "steps":array(object(json!({"id":string,"command":string,"argv":strings,"purpose":string,
                "reads":strings,"writes":strings,"expected_exit_codes":array(integer.clone()),"on_failure":string}),
                &["id","command","argv","purpose","reads","writes","expected_exit_codes","on_failure"]))}),
            &["schema", "steps", "warnings", "needs_recovery"],
        ),
        "event" => {
            let mut result = object(
                json!({"event":{"const":"result"},"schema":{"const":1},
                "ok":{"type":"boolean"},"exit_code":integer,"needs_human":{"type":"boolean"},
                "error":object(json!({"code":string,"message":string,"remedy":string}),&["code","message","remedy"]),
                "next_actions":array(object(json!({"why":string,"command":string}),&["why","command"])),
                "do_not":strings}),
                &[
                    "event",
                    "schema",
                    "ok",
                    "exit_code",
                    "next_actions",
                    "do_not",
                ],
            );
            result["oneOf"] = json!([
                {"properties":{"ok":{"const":true},"exit_code":{"const":0}},"required":["summary"]},
                {"properties":{"ok":{"const":false},"exit_code":{"minimum":1}},"required":["error","needs_human"]}]);
            json!({"oneOf":[
                object(json!({"event":{"const":"start"},"command":string,"version":string,"schema":{"const":1}}),
                    &["event","command","version","schema"]),
                object(json!({"event":{"const":"warning"},"code":string,"message":string,"explain":string}),
                    &["event","code","message","explain"]),
                object(json!({"event":{"const":"progress"},"phase":string,"done":integer,"total":integer}),
                    &["event","phase","done","total"]),result]})
        }
        "candidate" => candidate(),
        "manifest" => {
            let mut entry = candidate();
            // Human directory exports can skip readback, leaving even VERIFIED rows ok=false.
            entry["if"] = json!({"properties":{"ok":{"const":true}}});
            entry["then"] = json!({"properties":{"status":{"enum":["VERIFIED","LIVE"]}}});
            if let Some(required) = entry["required"].as_array_mut() {
                required.extend([json!("output"), json!("ok")]);
            }
            object(
                json!({"files":array(entry),"source_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                "warnings":strings,"replayed_blocks":integer}),
                &["source_sha256", "files", "warnings", "replayed_blocks"],
            )
        }
        "plugin-request" => object(
            json!({"schema":{"const":1},"candidate":candidate()}),
            &["schema", "candidate"],
        ),
        "plugin-response" => object(
            json!({"schema":{"const":1},"notes":strings}),
            &["schema", "notes"],
        ),
        _ => return Err(Error::Usage(format!("unknown schema {name}"))),
    };
    schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    schema["title"] = json!(format!("necrofs {name}"));
    Ok(schema)
}
