use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;
use xmusic_protocol::{MusicTrack, SearchMusicResult};

const VERSION_CHARS: &[&str] = &[
    // instrumental
    "instrumental", "inst", "karaoke", "backing track", "minus one", "minus vocal",
    "no vocal", "off vocal", "vocal removed", "伴奏", "伴唱", "卡拉ok", "纯音乐",
    "无人声", "去人声", "消音", "オフボーカル", "インスト", "반주", "노래방",
    // live
    "live", "concert", "tour", "festival", "stage", "session",
    "现场", "演唱会", "巡演", "音乐会", "ライブ", "공연", "라이브",
    // cover
    "cover", "tribute", "rendition", "remake", "翻唱", "致敬", "改编", "カバー", "커버",
    // remix
    "remix", "mix", "club", "dance", "extended", "house", "edm", "dj", "dub", "trap",
    "混音", "重混", "电音", "リミックス", "리믹스",
    // acoustic
    "acoustic", "unplugged", "stripped", "原声", "不插电", "アコースティック", "어쿠스틱",
    // demo
    "demo", "小样", "试听", "デモ", "데모",
    // speed
    "slowed", "slowed reverb", "sped up", "speed up", "nightcore",
    "慢速", "加速", "变速", "ナイトコア",
    // special instrumental
    "piano", "guitar", "orchestra", "symphony", "violin",
    "钢琴", "吉他", "管弦乐", "小提琴", "ピアノ", "ギター", "피아노", "기타",
];

fn singers_split_rxp() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"、|&|;|；|/|,|，|\|").unwrap())
}

fn filter_chars_rxp() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"[\s'.,，&"、()（）`~\-<>|/\]\[!！]"#).unwrap())
}

fn normalized_version_chars() -> &'static Vec<String> {
    static LIST: OnceLock<Vec<String>> = OnceLock::new();
    LIST.get_or_init(|| {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for &vc in VERSION_CHARS {
            let norm = filter_str(vc).to_lowercase();
            if !norm.is_empty() && seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
        out
    })
}

fn filter_str(s: &str) -> String {
    filter_chars_rxp().replace_all(s, "").into_owned()
}

fn sort_single(singer: &str) -> String {
    let mut parts: Vec<String> = singers_split_rxp()
        .split(singer)
        .map(|p| filter_str(p).to_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() <= 1 {
        return parts.into_iter().next().unwrap_or_default();
    }
    parts.sort();
    parts.join("、")
}

fn get_interval_seconds(interval: &str) -> i32 {
    let trimmed = interval.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    let mut total = 0i32;
    let mut unit = 1i32;
    for part in parts.iter().rev() {
        let Ok(v) = part.parse::<i32>() else {
            return 0;
        };
        total += v * unit;
        unit *= 60;
    }
    total
}

struct NormalizedCandidate {
    track: MusicTrack,
    f_singer: String,
    f_music_name: String,
    f_album_name: String,
    f_interval: i32,
}

/// Pure 1:1 port of Xmusic's `CrossSourceMatcher.findMatchingTracks`.
pub fn find_matching_tracks(
    target: &MusicTrack,
    source_results: &[SearchMusicResult],
) -> Vec<MusicTrack> {
    let f_music_name = filter_str(&target.name).to_lowercase();
    let f_singer = filter_str(&sort_single(&target.singer)).to_lowercase();
    let f_album_name = filter_str(&target.album_name).to_lowercase();
    let f_interval = get_interval_seconds(&target.interval);

    let is_equals_interval = |intv: i32| -> bool {
        let a = if f_interval != 0 { f_interval } else { intv };
        let b = if intv != 0 { intv } else { f_interval };
        (a - b).abs() <= 5
    };

    let is_equals_version_char = |candidate_name: &str| -> bool {
        for vc in normalized_version_chars() {
            if candidate_name.contains(vc.as_str()) != f_music_name.contains(vc.as_str()) {
                return false;
            }
        }
        true
    };

    let is_includes_name = |candidate_name: &str| -> bool {
        if candidate_name.is_empty() || f_music_name.is_empty() {
            return false;
        }
        (f_music_name.contains(candidate_name) || candidate_name.contains(&f_music_name))
            && is_equals_version_char(candidate_name)
    };

    let is_includes_singer = |candidate_singer: &str| -> bool {
        if f_singer.is_empty() {
            return true;
        }
        if candidate_singer.is_empty() {
            return false;
        }
        f_singer.contains(candidate_singer) || candidate_singer.contains(&f_singer)
    };

    let is_equals_album = |candidate_album: &str| -> bool {
        if f_album_name.is_empty() {
            true
        } else {
            f_album_name == candidate_album
        }
    };

    let mut per_source_hits: Vec<NormalizedCandidate> = Vec::new();

    for src_res in source_results {
        if src_res.list.is_empty() {
            continue;
        }
        let mut valid: Vec<NormalizedCandidate> = Vec::with_capacity(src_res.list.len());
        let mut matched_idx: Option<usize> = None;

        for raw_item in &src_res.list {
            let mut clean_track = raw_item.clone();
            clean_track.name = clean_track.name.trim().to_string();
            clean_track.singer = clean_track.singer.trim().to_string();
            let cand = NormalizedCandidate {
                f_singer: filter_str(&sort_single(&clean_track.singer).to_lowercase()),
                f_music_name: filter_str(&clean_track.name.to_lowercase()),
                f_album_name: filter_str(&clean_track.album_name.to_lowercase()),
                f_interval: get_interval_seconds(&clean_track.interval),
                track: clean_track,
            };
            if !is_equals_interval(cand.f_interval) {
                continue;
            }
            let exact_hit =
                matched_idx.is_none() && cand.f_music_name == f_music_name && is_includes_singer(&cand.f_singer);
            valid.push(cand);
            if exact_hit {
                matched_idx = Some(valid.len() - 1);
            }
        }

        if matched_idx.is_none() {
            matched_idx = valid
                .iter()
                .position(|c| c.f_singer == f_singer && is_includes_name(&c.f_music_name));
        }
        if matched_idx.is_none() {
            matched_idx = valid.iter().position(|c| {
                is_equals_album(&c.f_album_name)
                    && is_includes_singer(&c.f_singer)
                    && is_includes_name(&c.f_music_name)
            });
        }
        if let Some(idx) = matched_idx {
            per_source_hits.push(valid.swap_remove(idx));
        }
    }

    if per_source_hits.is_empty() {
        return Vec::new();
    }

    let mut remaining = per_source_hits;
    let mut ordered = Vec::with_capacity(remaining.len());

    let extract = |remaining: &mut Vec<NormalizedCandidate>,
                   ordered: &mut Vec<MusicTrack>,
                   pred: &dyn Fn(&NormalizedCandidate) -> bool| {
        let mut i = 0;
        while i < remaining.len() {
            if pred(&remaining[i]) {
                let item = remaining.remove(i);
                ordered.push(item.track);
            } else {
                i += 1;
            }
        }
    };

    extract(&mut remaining, &mut ordered, &|c| {
        c.f_singer == f_singer && c.f_music_name == f_music_name && c.track.interval == target.interval
    });
    extract(&mut remaining, &mut ordered, &|c| {
        c.f_music_name == f_music_name && c.f_singer == f_singer && c.f_album_name == f_album_name
    });
    extract(&mut remaining, &mut ordered, &|c| {
        c.f_singer == f_singer && c.f_music_name == f_music_name
    });
    extract(&mut remaining, &mut ordered, &|c| {
        c.f_music_name == f_music_name && c.track.interval == target.interval
    });
    extract(&mut remaining, &mut ordered, &|c| {
        c.f_singer == f_singer && c.track.interval == target.interval
    });
    extract(&mut remaining, &mut ordered, &|c| {
        c.track.interval == target.interval
    });
    extract(&mut remaining, &mut ordered, &|c| c.f_music_name == f_music_name);
    extract(&mut remaining, &mut ordered, &|c| c.f_singer == f_singer);
    extract(&mut remaining, &mut ordered, &|c| c.f_album_name == f_album_name);
    for rest in remaining {
        ordered.push(rest.track);
    }

    ordered
}
