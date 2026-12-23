use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use maxminddb::{geoip2, Reader};
use rusqlite::{params, Connection};
use sentinel_core::control_plane::is_tailscale_or_mesh_ip;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration as StdDuration;
use tracing::warn;

const DEFAULT_COUNTRY_MMDB_URL: &str =
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb";
const MAX_MMDB_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
const MAX_BATCH_REMOTE_GEO_IPS: usize = 100;
const MAX_FALLBACK_SINGLE_GEO_IPS: usize = 12;
const GEO_CACHE_TTL_DAYS: i64 = 7;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(super) struct PanelGeoLocation {
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub organization: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug)]
enum GeoMmdbReader {
    #[cfg(unix)]
    Mmap(Reader<maxminddb::Mmap>),
    ReadFile(Reader<Vec<u8>>),
}

impl GeoMmdbReader {
    fn open(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            // SAFETY: MMDB updates use atomic write-to-temp + rename, so the mapped
            // inode is never mutated in place while mapped. If mmap fails (e.g. virtual
            // filesystem), fall back cleanly to heap read.
            if let Ok(reader) = unsafe { Reader::open_mmap(path) } {
                return Ok(Self::Mmap(reader));
            }
        }
        let reader = Reader::open_readfile(path)?;
        Ok(Self::ReadFile(reader))
    }

    fn lookup_city_or_country(&self, ip: IpAddr, location: &mut PanelGeoLocation) {
        fn decode_city_or_country<S: AsRef<[u8]>>(
            reader: &Reader<S>,
            ip: IpAddr,
            location: &mut PanelGeoLocation,
        ) {
            if let Ok(result) = reader.lookup(ip) {
                if let Ok(Some(city)) = result.decode::<geoip2::City>() {
                    location.country_code = city
                        .country
                        .iso_code
                        .or(city.registered_country.iso_code)
                        .and_then(normalize_country_code);
                    location.country = pick_localized_name(&city.country.names)
                        .or_else(|| pick_localized_name(&city.registered_country.names));
                    location.region = city
                        .subdivisions
                        .first()
                        .and_then(|item| pick_localized_name(&item.names));
                    location.city = pick_localized_name(&city.city.names);
                } else if let Ok(Some(country)) = result.decode::<geoip2::Country>() {
                    location.country_code = country
                        .country
                        .iso_code
                        .or(country.registered_country.iso_code)
                        .and_then(normalize_country_code);
                    location.country = pick_localized_name(&country.country.names)
                        .or_else(|| pick_localized_name(&country.registered_country.names));
                }
            }
        }
        match self {
            #[cfg(unix)]
            Self::Mmap(r) => decode_city_or_country(r, ip, location),
            Self::ReadFile(r) => decode_city_or_country(r, ip, location),
        }
    }

    fn lookup_asn(&self, ip: IpAddr, location: &mut PanelGeoLocation) {
        fn decode_asn<S: AsRef<[u8]>>(
            reader: &Reader<S>,
            ip: IpAddr,
            location: &mut PanelGeoLocation,
        ) {
            if let Ok(result) = reader.lookup(ip) {
                if let Ok(Some(asn)) = result.decode::<geoip2::Asn>() {
                    location.asn = asn
                        .autonomous_system_number
                        .map(|number| format!("AS{number}"));
                    location.organization =
                        asn.autonomous_system_organization.and_then(safe_geo_text);
                }
            }
        }
        match self {
            #[cfg(unix)]
            Self::Mmap(r) => decode_asn(r, ip, location),
            Self::ReadFile(r) => decode_asn(r, ip, location),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct PanelGeoIpResolver {
    city: Option<GeoMmdbReader>,
    asn: Option<GeoMmdbReader>,
    city_path: Option<PathBuf>,
    asn_path: Option<PathBuf>,
}

impl PanelGeoIpResolver {
    pub(super) fn open(city_path: Option<&Path>, asn_path: Option<&Path>) -> Result<Self> {
        let clean_city = city_path.filter(|p| !p.as_os_str().is_empty());
        let clean_asn = asn_path.filter(|p| !p.as_os_str().is_empty());
        let city = match clean_city {
            Some(path) => Some(
                GeoMmdbReader::open(path)
                    .with_context(|| format!("open GeoIP city database {}", path.display()))?,
            ),
            None => None,
        };
        let asn = match clean_asn {
            Some(path) => Some(
                GeoMmdbReader::open(path)
                    .with_context(|| format!("open GeoIP ASN database {}", path.display()))?,
            ),
            None => None,
        };
        Ok(Self {
            city,
            asn,
            city_path: clean_city.map(Path::to_path_buf),
            asn_path: clean_asn.map(Path::to_path_buf),
        })
    }

    pub(super) fn open_with_autodiscover(
        database_url: &str,
        explicit_city: Option<&Path>,
        explicit_asn: Option<&Path>,
    ) -> Result<Self> {
        let mut resolver = Self::open(explicit_city, explicit_asn)?;
        let search_dirs = geoip_search_dirs(database_url);

        if resolver.city.is_none() {
            const CITY_CANDIDATES: &[&str] = &[
                "GeoLite2-City.mmdb",
                "dbip-city-lite.mmdb",
                "City.mmdb",
                "GeoLite2-Country.mmdb",
                "dbip-country-lite.mmdb",
                "Country.mmdb",
            ];
            for path in find_existing_mmdb(&search_dirs, CITY_CANDIDATES) {
                match GeoMmdbReader::open(&path) {
                    Ok(reader) => {
                        resolver.city = Some(reader);
                        resolver.city_path = Some(path);
                        break;
                    }
                    Err(err) => {
                        warn!(path = %path.display(), error = %err, "skipping unreadable auto-discovered GeoIP city/country database")
                    }
                }
            }
        }

        if resolver.asn.is_none() {
            const ASN_CANDIDATES: &[&str] =
                &["GeoLite2-ASN.mmdb", "dbip-asn-lite.mmdb", "ASN.mmdb"];
            for path in find_existing_mmdb(&search_dirs, ASN_CANDIDATES) {
                match GeoMmdbReader::open(&path) {
                    Ok(reader) => {
                        resolver.asn = Some(reader);
                        resolver.asn_path = Some(path);
                        break;
                    }
                    Err(err) => {
                        warn!(path = %path.display(), error = %err, "skipping unreadable auto-discovered GeoIP ASN database")
                    }
                }
            }
        }

        Ok(resolver)
    }

    pub(super) fn reload_in_place(
        &mut self,
        database_url: &str,
        explicit_city: Option<&Path>,
        explicit_asn: Option<&Path>,
    ) -> Result<()> {
        let next = Self::open_with_autodiscover(database_url, explicit_city, explicit_asn)?;
        *self = next;
        Ok(())
    }

    pub(super) fn status_json(&self, geoip_dir: &Path) -> Value {
        json!({
            "city_db_loaded": self.city.is_some(),
            "asn_db_loaded": self.asn.is_some(),
            "city_db_path": self.city_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            "asn_db_path": self.asn_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
            "geoip_dir": geoip_dir.display().to_string(),
        })
    }

    pub(super) fn lookup(&self, ip: IpAddr) -> Option<PanelGeoLocation> {
        let norm = unwrap_mapped_ip(ip);
        if !geoip_candidate(norm) {
            return None;
        }
        let mut location = PanelGeoLocation::default();
        if let Some(reader) = &self.city {
            reader.lookup_city_or_country(norm, &mut location);
        }
        if let Some(reader) = &self.asn {
            reader.lookup_asn(norm, &mut location);
        }
        if location.has_location() {
            location.source = Some("mmdb".to_string());
            Some(location)
        } else {
            None
        }
    }
}

impl PanelGeoLocation {
    pub(super) fn has_location(&self) -> bool {
        self.country_code.is_some()
            || self.country.is_some()
            || self.region.is_some()
            || self.city.is_some()
            || self.asn.is_some()
            || self.organization.is_some()
    }

    pub(super) fn has_detail(&self) -> bool {
        self.region.is_some() || self.city.is_some()
    }

    pub(super) fn merge_with(&mut self, fallback: &PanelGeoLocation) {
        let self_has_place_detail = self.region.is_some() || self.city.is_some();
        let fallback_has_place_detail = fallback.region.is_some() || fallback.city.is_some();
        if !self_has_place_detail && fallback_has_place_detail {
            // Keep country/region/city coherent rather than mixing a country-only DB
            // entry with a city-level lookup from a different country code.
            if fallback.country_code.is_some() {
                self.country_code = fallback.country_code.clone();
            }
            if fallback.country.is_some() {
                self.country = fallback.country.clone();
            }
            self.region = fallback.region.clone();
            self.city = fallback.city.clone();
        } else {
            if self.country_code.is_none() {
                self.country_code = fallback.country_code.clone();
            }
            if self.country.is_none() {
                self.country = fallback.country.clone();
            }
            if self.region.is_none() {
                self.region = fallback.region.clone();
            }
            if self.city.is_none() {
                self.city = fallback.city.clone();
            }
        }
        if self.asn.is_none() {
            self.asn = fallback.asn.clone();
        }
        if self.organization.is_none() {
            self.organization = fallback.organization.clone();
        }
        if self.source.is_none() || (!self_has_place_detail && fallback_has_place_detail) {
            self.source = fallback.source.clone();
        }
    }

    pub(super) fn format_label(&self) -> String {
        let mut geo_parts: Vec<String> = Vec::new();
        let country_part = self
            .country
            .as_deref()
            .or(self.country_code.as_deref())
            .unwrap_or("")
            .trim();
        if !country_part.is_empty() {
            geo_parts.push(country_part.to_string());
        }
        if let Some(region) = self
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !geo_parts.iter().any(|p| p.eq_ignore_ascii_case(region)) {
                geo_parts.push(region.to_string());
            }
        }
        if let Some(city) = self
            .city
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let duplicate = geo_parts.iter().any(|p| {
                p.eq_ignore_ascii_case(city)
                    || p.trim_end_matches('市') == city.trim_end_matches('市')
            });
            if !duplicate {
                geo_parts.push(city.to_string());
            }
        }
        let place = geo_parts.join(" ");

        let net_desc = match (
            self.organization
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            self.asn.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        ) {
            (Some(org), Some(asn)) => {
                if org.contains(asn) {
                    org.to_string()
                } else {
                    format!("{org} ({asn})")
                }
            }
            (Some(org), None) => org.to_string(),
            (None, Some(asn)) => asn.to_string(),
            (None, None) => String::new(),
        };

        match (place.is_empty(), net_desc.is_empty()) {
            (false, false) => format!("{place} · {net_desc}"),
            (false, true) => place,
            (true, false) => net_desc,
            (true, true) => String::new(),
        }
    }
}

pub(super) fn default_geoip_dir(database_url: &str) -> PathBuf {
    let raw = database_url.trim();
    let path_str = raw.strip_prefix("sqlite://").unwrap_or(raw);
    if path_str.is_empty() || path_str == ":memory:" {
        return PathBuf::from("geoip");
    }
    let db_path = Path::new(path_str);
    match db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join("geoip"),
        None => PathBuf::from("geoip"),
    }
}

fn geoip_search_dirs(database_url: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let default_dir = default_geoip_dir(database_url);
    dirs.push(default_dir.clone());
    if let Some(parent) = default_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        dirs.push(parent.to_path_buf());
    }
    for sys in [
        "/opt/liteguard-panel/data/geoip",
        "/var/lib/vps-sentinel-panel/geoip",
        "/usr/share/GeoIP",
        "/var/lib/GeoIP",
    ] {
        let p = PathBuf::from(sys);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

fn find_existing_mmdb(dirs: &[PathBuf], filenames: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for name in filenames {
        for dir in dirs {
            let candidate = dir.join(name);
            if candidate.is_file() {
                out.push(candidate);
            }
        }
    }
    out
}

fn pick_localized_name(names: &geoip2::Names<'_>) -> Option<String> {
    names
        .simplified_chinese
        .and_then(safe_geo_text)
        .or_else(|| names.english.and_then(safe_geo_text))
}

pub(super) fn classify_non_public_origin(ip: IpAddr) -> Option<PanelGeoLocation> {
    let norm = unwrap_mapped_ip(ip);
    if is_tailscale_or_mesh_ip(norm) {
        let is_v6 = matches!(norm, IpAddr::V6(_));
        return Some(PanelGeoLocation {
            country_code: Some("TS".to_string()),
            country: Some(if is_v6 {
                "Tailscale IPv6 组网".to_string()
            } else {
                "Tailscale / Mesh 组网".to_string()
            }),
            organization: Some(if is_v6 {
                "Tailscale Mesh IPv6".to_string()
            } else {
                "CGNAT 100.64/10".to_string()
            }),
            source: Some("local".to_string()),
            ..Default::default()
        });
    }
    if norm.is_loopback() {
        return Some(PanelGeoLocation {
            country: Some("本机回环".to_string()),
            source: Some("local".to_string()),
            ..Default::default()
        });
    }
    let is_private_lan = match norm {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    if is_private_lan {
        return Some(PanelGeoLocation {
            country: Some("局域网内网".to_string()),
            organization: Some("Private LAN".to_string()),
            source: Some("local".to_string()),
            ..Default::default()
        });
    }
    let is_link_local = match norm {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    };
    if is_link_local {
        return Some(PanelGeoLocation {
            country: Some("链路本地地址".to_string()),
            source: Some("local".to_string()),
            ..Default::default()
        });
    }
    None
}

pub(super) fn resolve_ip_geo_offline(
    raw_ip: &str,
    resolver: Option<&PanelGeoIpResolver>,
    cache: &HashMap<String, PanelGeoLocation>,
) -> Option<PanelGeoLocation> {
    let ip = raw_ip.trim().parse::<IpAddr>().ok().map(unwrap_mapped_ip)?;
    if let Some(local) = classify_non_public_origin(ip) {
        return Some(local);
    }
    let ip_str = ip.to_string();
    let mut loc = resolver.and_then(|r| r.lookup(ip)).unwrap_or_default();
    if let Some(cached) = cache.get(&ip_str) {
        loc.merge_with(cached);
    }
    loc.has_location().then_some(loc)
}

pub(super) fn load_ip_geo_cache_map(conn: &Connection) -> HashMap<String, PanelGeoLocation> {
    let mut map = HashMap::new();
    let cutoff = (Utc::now() - Duration::days(GEO_CACHE_TTL_DAYS)).to_rfc3339();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, country_code, country, region, city, asn, organization, source
         FROM ip_geo_cache
         WHERE updated_at >= ?1
         LIMIT 5000",
    ) {
        if let Ok(rows) = stmt.query_map(params![cutoff], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        }) {
            for (ip, cc, country, region, city, asn, org, source) in rows.flatten() {
                let loc = PanelGeoLocation {
                    country_code: non_empty_opt(&cc),
                    country: non_empty_opt(&country),
                    region: non_empty_opt(&region),
                    city: non_empty_opt(&city),
                    asn: non_empty_opt(&asn),
                    organization: non_empty_opt(&org),
                    source: non_empty_opt(&source).or_else(|| Some("geo_cache".to_string())),
                };
                if loc.has_location() {
                    map.insert(ip, loc);
                }
            }
        }
    }
    map
}

pub(super) fn upsert_ip_geo_cache(
    conn: &Connection,
    entries: &[(String, PanelGeoLocation)],
) -> Result<(), String> {
    if entries.is_empty() {
        return Ok(());
    }
    let now = Utc::now().to_rfc3339();
    let mut stmt = conn
        .prepare(
            "INSERT INTO ip_geo_cache (ip, country_code, country, region, city, asn, organization, source, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(ip) DO UPDATE SET
               country_code = CASE WHEN excluded.country_code != '' THEN excluded.country_code ELSE ip_geo_cache.country_code END,
               country = CASE WHEN excluded.country != '' THEN excluded.country ELSE ip_geo_cache.country END,
               region = CASE WHEN excluded.region != '' THEN excluded.region ELSE ip_geo_cache.region END,
               city = CASE WHEN excluded.city != '' THEN excluded.city ELSE ip_geo_cache.city END,
               asn = CASE WHEN excluded.asn != '' THEN excluded.asn ELSE ip_geo_cache.asn END,
               organization = CASE WHEN excluded.organization != '' THEN excluded.organization ELSE ip_geo_cache.organization END,
               source = excluded.source,
               updated_at = excluded.updated_at",
        )
        .map_err(|e| e.to_string())?;
    for (ip, loc) in entries {
        if !loc.has_location() {
            continue;
        }
        stmt.execute(params![
            ip,
            loc.country_code.as_deref().unwrap_or(""),
            loc.country.as_deref().unwrap_or(""),
            loc.region.as_deref().unwrap_or(""),
            loc.city.as_deref().unwrap_or(""),
            loc.asn.as_deref().unwrap_or(""),
            loc.organization.as_deref().unwrap_or(""),
            loc.source.as_deref().unwrap_or("geo_cache"),
            now,
        ])
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IpApiBatchEntry {
    query: Option<String>,
    status: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    region_name: Option<String>,
    city: Option<String>,
    isp: Option<String>,
    org: Option<String>,
    #[serde(rename = "as")]
    as_field: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpWhoIsResponse {
    success: Option<bool>,
    country: Option<String>,
    country_code: Option<String>,
    region: Option<String>,
    city: Option<String>,
    connection: Option<IpWhoIsConnection>,
}

#[derive(Debug, Deserialize)]
struct IpWhoIsConnection {
    asn: Option<u32>,
    org: Option<String>,
    isp: Option<String>,
}

fn parse_asn_and_org(
    as_raw: Option<&str>,
    isp: Option<&str>,
    org: Option<&str>,
) -> (Option<String>, Option<String>) {
    let mut asn = None;
    let mut as_org = None;
    if let Some(raw) = as_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let mut parts = raw.splitn(2, char::is_whitespace);
        if let Some(first) = parts.next() {
            if first.to_ascii_uppercase().starts_with("AS") && first.len() <= 16 {
                asn = safe_geo_text(&first.to_ascii_uppercase());
            }
        }
        if let Some(rest) = parts.next() {
            as_org = safe_geo_text(rest);
        }
    }
    let chosen_org = isp
        .and_then(safe_geo_text)
        .or_else(|| org.and_then(safe_geo_text))
        .or(as_org);
    (asn, chosen_org)
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(format!(
                "GeoIP response exceeds max size ({len} > {max_bytes})"
            ));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("read GeoIP body failed: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err("GeoIP response exceeded size cap".to_string());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub(super) async fn fetch_remote_ip_geo_batch(
    raw_ips: &[IpAddr],
) -> Result<Vec<(String, PanelGeoLocation)>, String> {
    let mut unique = BTreeSet::new();
    for ip in raw_ips {
        let norm = unwrap_mapped_ip(*ip);
        if geoip_candidate(norm) {
            unique.insert(norm.to_string());
            if unique.len() >= MAX_BATCH_REMOTE_GEO_IPS {
                break;
            }
        }
    }
    if unique.is_empty() {
        return Ok(Vec::new());
    }
    let query_list: Vec<String> = unique.into_iter().collect();

    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("LiteGuard-Panel/0.3")
        .build()
        .map_err(|e| format!("build GeoIP HTTP client: {e}"))?;

    let mut resolved: HashMap<String, PanelGeoLocation> = HashMap::new();
    if let Ok(resp) = client
        .post("http://ip-api.com/batch?lang=zh-CN&fields=status,query,country,countryCode,regionName,city,isp,org,as")
        .json(&query_list)
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(bytes) = read_bounded_bytes(resp, 512 * 1024).await {
                if let Ok(entries) = serde_json::from_slice::<Vec<IpApiBatchEntry>>(&bytes) {
                    for entry in entries {
                        if entry.status.as_deref() != Some("success") {
                            continue;
                        }
                        let Some(q) = entry.query.as_deref().and_then(|s| s.parse::<IpAddr>().ok()) else {
                            continue;
                        };
                        let q_norm = unwrap_mapped_ip(q).to_string();
                        let (asn, org) = parse_asn_and_org(
                            entry.as_field.as_deref(),
                            entry.isp.as_deref(),
                            entry.org.as_deref(),
                        );
                        let loc = PanelGeoLocation {
                            country_code: entry.country_code.as_deref().and_then(normalize_country_code),
                            country: entry.country.as_deref().and_then(safe_geo_text),
                            region: entry.region_name.as_deref().and_then(safe_geo_text),
                            city: entry.city.as_deref().and_then(safe_geo_text),
                            asn,
                            organization: org,
                            source: Some("ip-api".to_string()),
                        };
                        if loc.has_location() {
                            resolved.insert(q_norm, loc);
                        }
                    }
                }
            }
        }
    }

    let missing: Vec<String> = query_list
        .into_iter()
        .filter(|ip| !resolved.contains_key(ip))
        .take(MAX_FALLBACK_SINGLE_GEO_IPS)
        .collect();
    for ip_str in missing {
        let url = format!("https://ipwho.is/{ip_str}?lang=zh-CN");
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(bytes) = read_bounded_bytes(resp, 64 * 1024).await {
                    if let Ok(parsed) = serde_json::from_slice::<IpWhoIsResponse>(&bytes) {
                        if parsed.success == Some(true) {
                            let conn = parsed.connection.as_ref();
                            let asn = conn.and_then(|c| c.asn).map(|n| format!("AS{n}"));
                            let org = conn
                                .and_then(|c| c.isp.as_deref().and_then(safe_geo_text))
                                .or_else(|| {
                                    conn.and_then(|c| c.org.as_deref().and_then(safe_geo_text))
                                });
                            let loc = PanelGeoLocation {
                                country_code: parsed
                                    .country_code
                                    .as_deref()
                                    .and_then(normalize_country_code),
                                country: parsed.country.as_deref().and_then(safe_geo_text),
                                region: parsed.region.as_deref().and_then(safe_geo_text),
                                city: parsed.city.as_deref().and_then(safe_geo_text),
                                asn,
                                organization: org,
                                source: Some("ipwho".to_string()),
                            };
                            if loc.has_location() {
                                resolved.insert(ip_str, loc);
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(resolved.into_iter().collect())
}

pub(super) async fn sync_default_country_mmdb(
    geoip_dir: &Path,
) -> Result<(PathBuf, usize), String> {
    std::fs::create_dir_all(geoip_dir)
        .map_err(|e| format!("create GeoIP dir {}: {e}", geoip_dir.display()))?;
    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(4))
        .user_agent("LiteGuard-Panel/0.3")
        .build()
        .map_err(|e| format!("build MMDB client: {e}"))?;
    let resp = client
        .get(DEFAULT_COUNTRY_MMDB_URL)
        .send()
        .await
        .map_err(|e| format!("download Country.mmdb failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("download Country.mmdb HTTP {}", resp.status()));
    }
    let bytes = read_bounded_bytes(resp, MAX_MMDB_DOWNLOAD_BYTES).await?;
    let size = bytes.len();
    Reader::from_source(bytes.as_slice())
        .map_err(|e| format!("downloaded file is not a valid MaxMind MMDB: {e}"))?;
    let dest = geoip_dir.join("Country.mmdb");
    let tmp = geoip_dir.join("Country.mmdb.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| format!("write MMDB temp file: {e}"))?;
    drop(bytes);
    sentinel_core::mem_tune::trim_heap_to_os();
    std::fs::rename(&tmp, &dest).map_err(|e| format!("activate Country.mmdb: {e}"))?;
    Ok((dest, size))
}

fn non_empty_opt(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(super) fn unwrap_mapped_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn normalize_country_code(value: &str) -> Option<String> {
    let code = value.trim().to_ascii_uppercase();
    if code.len() == 2 && code.chars().all(|ch| ch.is_ascii_alphabetic()) {
        Some(code)
    } else {
        None
    }
}

fn safe_geo_text(value: &str) -> Option<String> {
    let cleaned = value.trim();
    if cleaned.is_empty()
        || cleaned.len() > 128
        || cleaned.parse::<IpAddr>().is_ok()
        || cleaned
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '<' | '>' | '"' | '\'' | '`'))
    {
        return None;
    }
    Some(cleaned.to_string())
}

pub(super) fn geoip_candidate(ip: IpAddr) -> bool {
    let norm = unwrap_mapped_ip(ip);
    if is_tailscale_or_mesh_ip(norm) {
        return false;
    }
    match norm {
        IpAddr::V4(ip) => public_ipv4(ip),
        IpAddr::V6(ip) => public_ipv6(ip),
    }
}

fn public_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.octets()[0] == 0
        || ip.octets()[0] >= 224)
}

fn public_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ((segments[0] & 0xfe00) == 0xfc00)
        || ((segments[0] & 0xffc0) == 0xfe80)
        || ((segments[0] & 0xff00) == 0xff00)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geoip_skips_non_public_and_tailscale_addresses() {
        assert!(!geoip_candidate(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!geoip_candidate(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!geoip_candidate(IpAddr::V4(Ipv4Addr::new(
            100, 68, 206, 110
        ))));
        assert!(!geoip_candidate(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!geoip_candidate(
            "fd7a:115c:a1e0::b33a:ce6f".parse().unwrap()
        ));
        assert!(geoip_candidate(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(geoip_candidate("2606:b740:49::111".parse().unwrap()));
    }

    #[test]
    fn geo_text_rejects_ips_and_control_chars() {
        assert_eq!(safe_geo_text("Singapore").as_deref(), Some("Singapore"));
        assert_eq!(safe_geo_text("中国").as_deref(), Some("中国"));
        assert_eq!(safe_geo_text("1.2.3.4"), None);
        assert_eq!(safe_geo_text("<script>"), None);
    }

    #[test]
    fn geo_location_formats_and_merges_cleanly() {
        let mut mmdb = PanelGeoLocation {
            country_code: Some("CN".to_string()),
            country: Some("中国".to_string()),
            source: Some("mmdb".to_string()),
            ..Default::default()
        };
        let cache = PanelGeoLocation {
            country_code: Some("CN".to_string()),
            country: Some("中国".to_string()),
            region: Some("上海市".to_string()),
            city: Some("上海".to_string()),
            asn: Some("AS37963".to_string()),
            organization: Some("Aliyun Computing".to_string()),
            source: Some("ip-api".to_string()),
        };
        mmdb.merge_with(&cache);
        assert_eq!(
            mmdb.format_label(),
            "中国 上海市 · Aliyun Computing (AS37963)"
        );

        // Country-only DB with different country_code must not cross-stitch US + Toronto
        let mut us_only = PanelGeoLocation {
            country_code: Some("US".to_string()),
            country: Some("美国".to_string()),
            asn: Some("AS14618".to_string()),
            source: Some("mmdb".to_string()),
            ..Default::default()
        };
        let ca_city = PanelGeoLocation {
            country_code: Some("CA".to_string()),
            country: Some("加拿大".to_string()),
            region: Some("安大略".to_string()),
            city: Some("多伦多".to_string()),
            organization: Some("Tailscale Inc.".to_string()),
            source: Some("ip-api".to_string()),
            ..Default::default()
        };
        us_only.merge_with(&ca_city);
        assert_eq!(
            us_only.format_label(),
            "加拿大 安大略 多伦多 · Tailscale Inc. (AS14618)"
        );
    }

    #[test]
    fn ip_geo_cache_round_trips_and_resolves_offline() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE ip_geo_cache (
                ip TEXT PRIMARY KEY,
                country_code TEXT NOT NULL DEFAULT '',
                country TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT '',
                city TEXT NOT NULL DEFAULT '',
                asn TEXT NOT NULL DEFAULT '',
                organization TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );",
        )
        .unwrap();

        let loc = PanelGeoLocation {
            country_code: Some("CA".to_string()),
            country: Some("加拿大".to_string()),
            region: Some("安大略".to_string()),
            city: Some("多伦多".to_string()),
            asn: Some("AS16509".to_string()),
            organization: Some("Tailscale Inc.".to_string()),
            source: Some("ip-api".to_string()),
        };
        upsert_ip_geo_cache(&conn, &[("2606:b740:49::111".to_string(), loc)]).unwrap();
        let map = load_ip_geo_cache_map(&conn);

        let hit = resolve_ip_geo_offline("2606:b740:49::111", None, &map).unwrap();
        assert_eq!(
            hit.format_label(),
            "加拿大 安大略 多伦多 · Tailscale Inc. (AS16509)"
        );

        let mesh_hit = resolve_ip_geo_offline("100.68.206.110", None, &map).unwrap();
        assert!(mesh_hit.format_label().contains("Tailscale"));
    }
}
