//! Filtre de confidentialité des rapports destinés à un dépôt **public** (V1.8.1).
//!
//! [`crate::exec::redact`] masque les *secrets*. Un rapport automatique quitte l'instance pour
//! GitHub : ce module masque en plus ce qui décrit l'installation de l'utilisateur sans être un
//! secret — adresses IP et MAC, noms d'hôte, adresses e-mail, nom du compte dans les chemins.
//! Un compte reconnu dans un chemin ou une variable d'identité est ensuite retiré du reste du
//! rapport ([`mask_known_accounts`]), où il n'apparaît que comme un mot.
//!
//! Le filtre est volontairement prudent : l'hôte d'une URL est masqué sauf s'il figure dans une
//! courte liste d'hôtes publics. Il reste heuristique (un nom de domaine cité en texte libre ne se
//! distingue pas d'un nom de fichier) : le corps masqué est toujours renvoyé à l'appelant, qui le
//! relit avant de publier. Même discipline que `exec::redact` : ni `unsafe`, ni regex, ni
//! indexation paniquante.

pub const IP_MARKER: &str = "[IP]";
pub const MAC_MARKER: &str = "[MAC]";
pub const USER_MARKER: &str = "[USER]";
pub const EMAIL_MARKER: &str = "[EMAIL]";
pub const HOST_MARKER: &str = "[HOST]";
/// Forme `MACHINE\compte` renvoyée par `whoami` sous Windows.
const HOST_USER_MARKER: &str = "[HOST]\\[USER]";

/// Marqueur posé par `exec::redact` à la place des identifiants d'une URL.
const REDACTED_USERINFO: &str = "[REDACTED]@";

/// Domaines publics conservés tels quels dans une URL (comparaison par suffixe de domaine).
const PUBLIC_HOST_SUFFIXES: &[&str] = &[
    "github.com",
    "githubusercontent.com",
    "github.io",
    "gitlab.com",
    "codeberg.org",
    "docs.rs",
    "crates.io",
    "rust-lang.org",
    "docker.com",
    "docker.io",
    "ghcr.io",
    "npmjs.com",
    "npmjs.org",
    "pypi.org",
    "huggingface.co",
    "qdrant.tech",
    "modelcontextprotocol.io",
    "polyformproject.org",
    "example.com",
    "example.org",
    "example.net",
];

/// Hôtes locaux ou propres au `compose.yaml` public de Trimtab : ils n'identifient personne.
const LOCAL_HOSTS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "host.docker.internal",
    "gateway.docker.internal",
    "trimtab",
    "qdrant",
];

/// Suffixes réservés aux réseaux privés : un nom qui en porte un est un hôte interne.
const INTERNAL_HOST_SUFFIXES: &[&str] = &[
    ".lan",
    ".local",
    ".internal",
    ".intra",
    ".intranet",
    ".corp",
    ".localdomain",
    ".home.arpa",
];

/// Préfixes des noms de machine générés par Windows (`DESKTOP-9K2JQ4L`).
const MACHINE_NAME_PREFIXES: &[&str] = &["DESKTOP-", "LAPTOP-", "WIN-"];
const MACHINE_NAME_MIN_SUFFIX: usize = 7;

/// Clés dont la valeur est un nom de compte (`USERNAME=…`, `"user": "…"`).
const USER_KEYS: &[&str] = &["USER", "USERNAME", "LOGNAME", "USERDOMAIN", "SUDO_USER"];
/// Clés dont la valeur est un nom d'hôte (`Host: …`, `COMPUTERNAME=…`).
const HOST_KEYS: &[&str] = &[
    "HOST",
    "HOSTNAME",
    "COMPUTERNAME",
    "USERDNSDOMAIN",
    "LOGONSERVER",
    "SERVER_NAME",
];
const HOST_KEY_SUFFIXES: &[&str] = &["_HOST", "_HOSTNAME"];

/// Comptes génériques (conteneurs, CI, dossiers partagés) : aucun n'identifie une personne.
const GENERIC_ACCOUNTS: &[&str] = &[
    "public",
    "default",
    "shared",
    "trimtab",
    "runner",
    "runneradmin",
    "ubuntu",
    "user",
];

/// Comptes de service et mots techniques : masqués dans un chemin comme tout compte, mais jamais
/// recherchés ailleurs dans le rapport, où ce sont des mots ordinaires (`/v1/admin/...`).
const COMMON_ACCOUNT_WORDS: &[&str] = &[
    "admin",
    "administrator",
    "administrateur",
    "root",
    "guest",
    "owner",
    "utilisateur",
    "test",
    "tester",
    "demo",
    "docker",
    "vagrant",
    "jenkins",
    "gitlab",
    "github",
    "postgres",
    "mysql",
    "redis",
    "nginx",
    "node",
    "build",
    "deploy",
    "service",
    "system",
    "agent",
    "server",
    "client",
    "local",
    "home",
    "work",
    "main",
    "master",
    "code",
    "data",
    "debian",
    "vscode",
    "codespace",
    "gitpod",
    "azureuser",
    "nobody",
    "daemon",
    "operator",
    "backup",
    "support",
];

/// Mots des marqueurs eux-mêmes : les rechercher réécrirait `[HOST]` en `[[USER]]`.
const MARKER_WORDS: &[&str] = &["user", "host", "email", "redacted"];

/// En deçà, un nom de compte se confond trop souvent avec un mot courant.
const MIN_KNOWN_ACCOUNT_BYTES: usize = 4;
const MAX_KNOWN_ACCOUNT_BYTES: usize = 64;
/// Nombre de comptes retenus pour un même rapport.
const MAX_KNOWN_ACCOUNTS: usize = 8;

const MAX_KEY_BYTES: usize = 40;
const MAX_EMAIL_LOCAL_BYTES: usize = 64;
const MAX_HOST_BYTES: usize = 253;
const MAX_IPV6_BYTES: usize = 45;
/// Fenêtre d'exploration d'un nom de compte Windows contenant des espaces.
const SPACED_NAME_WINDOW: usize = 48;
const SPACED_NAME_MAX_SPACES: usize = 3;

/// Résultat du filtre : texte masqué, nombre de masquages appliqués et comptes reconnus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scrubbed {
    pub text: String,
    pub masked: u32,
    /// Noms de compte reconnus (répertoire personnel, variable d'identité) et assez distinctifs
    /// pour être recherchés dans les autres champs du rapport.
    pub accounts: Vec<String>,
}

enum Hit {
    /// Recopie `keep` octets, puis remplace les `skip` suivants par `marker`.
    Mask {
        keep: usize,
        skip: usize,
        marker: &'static str,
    },
    /// Recopie `len` octets tels quels : valeur reconnue et volontairement conservée.
    Pass(usize),
}

impl Hit {
    const fn mask(keep: usize, skip: usize, marker: &'static str) -> Self {
        Self::Mask { keep, skip, marker }
    }
}

/// Masque les détails d'installation (IP, MAC, hôtes, e-mails, comptes) d'un texte déjà passé
/// par [`crate::exec::redact::redact_secrets`].
pub fn scrub_private_details(input: &str) -> Scrubbed {
    let mut out = String::with_capacity(input.len());
    let mut masked: u32 = 0;
    let mut accounts: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(rest) = input.get(i..).filter(|r| !r.is_empty()) {
        let before = input.get(..i).unwrap_or_default();
        let step = match find_hit(before, rest) {
            Some(Hit::Mask { keep, skip, marker }) => rest
                .get(..keep)
                .filter(|_| skip > 0 && rest.is_char_boundary(keep + skip))
                .map(|kept| {
                    out.push_str(kept);
                    out.push_str(marker);
                    masked = masked.saturating_add(1);
                    if let Some(name) = rest
                        .get(keep..keep + skip)
                        .and_then(|hidden| account_of(hidden, marker))
                    {
                        remember_account(&mut accounts, name);
                    }
                    keep + skip
                }),
            Some(Hit::Pass(len)) => rest.get(..len).filter(|_| len > 0).map(|kept| {
                out.push_str(kept);
                len
            }),
            None => None,
        };
        i += step.unwrap_or_else(|| {
            let len = rest.chars().next().map_or(1, char::len_utf8);
            out.push_str(rest.get(..len).unwrap_or_default());
            len
        });
    }
    Scrubbed {
        text: out,
        masked,
        accounts,
    }
}

/// Nom de compte porté par une valeur masquée `[USER]` ou `[HOST]\[USER]` : sans le domaine ou la
/// machine qui le précède (`MACHINE\compte`), ni le domaine qui le suit (`compte@domaine`).
fn account_of<'a>(hidden: &'a str, marker: &str) -> Option<&'a str> {
    if marker != USER_MARKER && marker != HOST_USER_MARKER {
        return None;
    }
    hidden.rsplit('\\').next()?.split('@').next()
}

/// Retient un compte pour le rechercher ailleurs dans le rapport. Un nom en plusieurs mots
/// (`C:\Users\Jean Dupont`) est retenu en entier, puis mot par mot.
pub fn remember_account(known: &mut Vec<String>, name: &str) {
    let name = name.trim();
    remember_word(known, name);
    if name.contains(' ') {
        for part in name.split(' ') {
            remember_word(known, part);
        }
    }
}

/// Ne retient qu'un nom assez distinctif : ni trop court, ni purement numérique, ni compte
/// générique, ni mot technique courant. La liste est bornée et sans doublon (casse ignorée).
fn remember_word(known: &mut Vec<String>, name: &str) {
    let distinctive = (MIN_KNOWN_ACCOUNT_BYTES..=MAX_KNOWN_ACCOUNT_BYTES).contains(&name.len())
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name.bytes().any(|b| b.is_ascii_alphabetic())
        && !GENERIC_ACCOUNTS
            .iter()
            .chain(COMMON_ACCOUNT_WORDS)
            .chain(MARKER_WORDS)
            .any(|word| name.eq_ignore_ascii_case(word));
    if distinctive
        && known.len() < MAX_KNOWN_ACCOUNTS
        && !known.iter().any(|k| k.eq_ignore_ascii_case(name))
    {
        known.push(name.to_string());
    }
}

/// Masque les occurrences isolées de comptes déjà reconnus dans le même rapport : un nom vu dans
/// `C:\Users\<compte>` ou `USERNAME=<compte>` est aussi retiré d'une phrase, d'un titre ou d'un
/// nom de machine (`<compte>-portable`). La casse ASCII est ignorée, les limites de mot respectées.
pub fn mask_known_accounts(input: &str, accounts: &[String]) -> Scrubbed {
    let mut out = String::with_capacity(input.len());
    let mut masked: u32 = 0;
    let mut i = 0usize;
    while let Some(rest) = input.get(i..).filter(|r| !r.is_empty()) {
        let prev = input.get(..i).and_then(|b| b.as_bytes().last().copied());
        let known = if prev.is_some_and(is_word_byte) {
            None
        } else {
            known_account_len(rest, accounts)
        };
        i += if let Some(len) = known {
            out.push_str(USER_MARKER);
            masked = masked.saturating_add(1);
            len
        } else {
            let len = rest.chars().next().map_or(1, char::len_utf8);
            out.push_str(rest.get(..len).unwrap_or_default());
            len
        };
    }
    Scrubbed {
        text: out,
        masked,
        accounts: Vec::new(),
    }
}

/// Longueur du plus long compte connu qui commence `rest` et s'arrête sur une limite de mot.
fn known_account_len(rest: &str, accounts: &[String]) -> Option<usize> {
    accounts
        .iter()
        .filter_map(|name| {
            let head = rest.get(..name.len())?;
            let ends_word = !rest
                .as_bytes()
                .get(name.len())
                .copied()
                .is_some_and(is_word_byte);
            (ends_word && head.eq_ignore_ascii_case(name)).then_some(name.len())
        })
        .max()
}

fn find_hit(before: &str, rest: &str) -> Option<Hit> {
    let first = *rest.as_bytes().first()?;
    let prev = before.as_bytes().last().copied();
    match first {
        b':' => match_url_host(before, rest).or_else(|| match_ipv6(before, rest)),
        b'\\' => match_unc_host(prev, rest).or_else(|| match_home_dir(prev, rest)),
        b'/' => match_home_dir(prev, rest),
        _ if first.is_ascii_alphanumeric() && !prev.is_some_and(is_word_byte) => {
            match_identity_key(prev, rest)
                .or_else(|| match_email(rest))
                .or_else(|| match_mac(before, rest))
                .or_else(|| match_ipv4(before, rest))
                .or_else(|| match_ipv6(before, rest))
                .or_else(|| match_named_host(prev, rest))
        }
        _ => None,
    }
}

const fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Nombre d'octets en tête de `bytes` (à partir de `from`) qui satisfont `accept`, borné à `max`.
fn run_len(bytes: &[u8], from: usize, max: usize, accept: impl Fn(u8) -> bool) -> usize {
    bytes
        .iter()
        .skip(from)
        .take(max)
        .take_while(|b| accept(**b))
        .count()
}

fn eq_normalized_key(key: &str, expected: &str) -> bool {
    key.len() == expected.len() && ends_with_normalized_key(key, expected)
}

/// Compare la fin de `key` à `expected` (majuscules, `-` assimilé à `_`), sans allocation.
fn ends_with_normalized_key(key: &str, expected: &str) -> bool {
    key.len() >= expected.len()
        && key.bytes().rev().zip(expected.bytes().rev()).all(|(k, e)| {
            let k = if k == b'-' {
                b'_'
            } else {
                k.to_ascii_uppercase()
            };
            k == e
        })
}

fn ends_with_ignore_ascii_case(word: &str, suffix: &str) -> bool {
    word.len()
        .checked_sub(suffix.len())
        .and_then(|start| word.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Vrai pour un hôte sans valeur d'identification : boucle locale, service du compose public
/// ou domaine public connu. Le port éventuel est ignoré.
fn is_harmless_host(host: &str) -> bool {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    if ipv4_len(name) == Some(name.len()) {
        return is_unroutable_ipv4(name);
    }
    LOCAL_HOSTS.iter().any(|h| name.eq_ignore_ascii_case(h))
        || ends_with_ignore_ascii_case(name, ".localhost")
        || PUBLIC_HOST_SUFFIXES.iter().any(|suffix| {
            name.eq_ignore_ascii_case(suffix)
                || name
                    .len()
                    .checked_sub(suffix.len() + 1)
                    .and_then(|dot| name.get(dot..))
                    .is_some_and(|tail| {
                        tail.starts_with('.')
                            && tail
                                .get(1..)
                                .is_some_and(|t| t.eq_ignore_ascii_case(suffix))
                    })
        })
}

/// Boucle locale (`127.0.0.0/8`) et adresse indéfinie : elles ne désignent aucune machine.
fn is_unroutable_ipv4(addr: &str) -> bool {
    addr.starts_with("127.") || addr == "0.0.0.0"
}

// --- URL -----------------------------------------------------------------------------------

/// `scheme://hôte` : masque l'hôte, sauf s'il est local ou public. Port et chemin sont conservés.
fn match_url_host(before: &str, rest: &str) -> Option<Hit> {
    let after = rest.strip_prefix("://")?;
    if !before
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_alphanumeric)
    {
        return None;
    }
    let userinfo = if after.starts_with(REDACTED_USERINFO) {
        REDACTED_USERINFO.len()
    } else {
        0
    };
    let authority = after.get(userinfo..)?;
    let host_len = run_len(authority.as_bytes(), 0, MAX_HOST_BYTES, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
    });
    let host = authority.get(..host_len).filter(|h| !h.is_empty())?;
    let keep = "://".len() + userinfo;
    if is_harmless_host(host) {
        return Some(Hit::Pass(keep + host_len));
    }
    let marker = if ipv4_len(host) == Some(host.len()) {
        IP_MARKER
    } else {
        HOST_MARKER
    };
    Some(Hit::mask(keep, host_len, marker))
}

// --- E-mail --------------------------------------------------------------------------------

fn match_email(rest: &str) -> Option<Hit> {
    let bytes = rest.as_bytes();
    let local_len = run_len(bytes, 0, MAX_EMAIL_LOCAL_BYTES + 1, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
    });
    if local_len == 0 || local_len > MAX_EMAIL_LOCAL_BYTES || bytes.get(local_len) != Some(&b'@') {
        return None;
    }
    let domain_start = local_len + 1;
    let mut domain_len = run_len(bytes, domain_start, MAX_HOST_BYTES, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
    });
    while domain_len > 0 && matches!(bytes.get(domain_start + domain_len - 1), Some(b'.' | b'-')) {
        domain_len -= 1;
    }
    let domain = rest.get(domain_start..domain_start + domain_len)?;
    let (name, tld) = domain.rsplit_once('.')?;
    let tld_ok = (2..=24).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic());
    if name.is_empty() || name.starts_with('.') || domain.contains("..") || !tld_ok {
        return None;
    }
    // `git@github.com:propriétaire/dépôt.git` est une URL de dépôt, pas une adresse.
    if rest
        .get(..local_len)
        .is_some_and(|l| l.eq_ignore_ascii_case("git"))
    {
        return Some(Hit::Pass(domain_start));
    }
    Some(Hit::mask(0, domain_start + domain_len, EMAIL_MARKER))
}

// --- Chemins -------------------------------------------------------------------------------

/// Longueur du séparateur de chemin à `pos` : `/`, `\` ou `\\` (chemin Windows échappé en JSON).
fn separator_len(bytes: &[u8], pos: usize) -> Option<usize> {
    match bytes.get(pos) {
        Some(b'/') => Some(1),
        Some(b'\\') if bytes.get(pos + 1) == Some(&b'\\') => Some(2),
        Some(b'\\') => Some(1),
        _ => None,
    }
}

const fn is_account_end(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'/' | b'\\'
                | b'"'
                | b'\''
                | b'`'
                | b'<'
                | b'>'
                | b'|'
                | b':'
                | b'*'
                | b'?'
                | b','
                | b';'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'='
        )
}

/// Répertoire personnel : `C:\Users\<compte>`, `/Users/<compte>`, `/home/<compte>`.
fn match_home_dir(prev: Option<u8>, rest: &str) -> Option<Hit> {
    let bytes = rest.as_bytes();
    let sep1 = separator_len(bytes, 0)?;
    let dir = rest.get(sep1..sep1 + 5)?;
    let (dir_len, is_users) = if dir.eq_ignore_ascii_case("users") {
        (5, true)
    } else if dir.get(..4).is_some_and(|d| d == "home") {
        (4, false)
    } else {
        return None;
    };
    let sep2 = separator_len(bytes, sep1 + dir_len)?;
    let windows_style = bytes.first() == Some(&b'\\') || bytes.get(sep1 + dir_len) == Some(&b'\\');
    let accepted = if is_users {
        // `/users/…` en minuscules avec des barres obliques est un chemin d'URL, pas un dossier.
        windows_style || dir == "Users"
    } else {
        windows_style || !prev.is_some_and(|b| is_word_byte(b) || matches!(b, b'.' | b'-' | b'~'))
    };
    if !accepted {
        return None;
    }
    let name_start = sep1 + dir_len + sep2;
    let mut name_len = run_len(bytes, name_start, usize::MAX, |b| !is_account_end(b));
    if name_len == 0 {
        return None;
    }
    if windows_style && bytes.get(name_start + name_len) == Some(&b' ') {
        name_len = spaced_account_len(bytes, name_start, name_len);
    }
    let name = rest.get(name_start..name_start + name_len)?;
    if GENERIC_ACCOUNTS
        .iter()
        .any(|g| name.eq_ignore_ascii_case(g))
    {
        return Some(Hit::Pass(name_start + name_len));
    }
    Some(Hit::mask(name_start, name_len, USER_MARKER))
}

/// Étend un nom de compte Windows contenant des espaces (`C:\Users\Jean Dupont\…`) jusqu'à la
/// barre oblique inverse suivante, si elle est proche et qu'aucun autre séparateur ne s'interpose.
fn spaced_account_len(bytes: &[u8], name_start: usize, name_len: usize) -> usize {
    let mut spaces = 0usize;
    for (offset, b) in bytes
        .iter()
        .enumerate()
        .skip(name_start + name_len)
        .take(SPACED_NAME_WINDOW)
    {
        match *b {
            b'\\' => return offset - name_start,
            b' ' => {
                spaces += 1;
                if spaces > SPACED_NAME_MAX_SPACES {
                    break;
                }
            }
            other if is_account_end(other) => break,
            _ => {}
        }
    }
    name_len
}

/// Partage réseau `\\serveur\partage` : masque le serveur.
fn match_unc_host(prev: Option<u8>, rest: &str) -> Option<Hit> {
    let at_token_start = prev.is_none_or(|b| {
        b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'`' | b'=' | b'(' | b'[' | b',')
    });
    if !at_token_start {
        return None;
    }
    let bytes = rest.as_bytes();
    let slashes = run_len(bytes, 0, 5, |b| b == b'\\');
    if slashes != 2 && slashes != 4 {
        return None;
    }
    let host_len = run_len(bytes, slashes, MAX_HOST_BYTES, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'$' | b'?')
    });
    let host = rest
        .get(slashes..slashes + host_len)
        .filter(|h| !h.is_empty())?;
    if bytes.get(slashes + host_len) != Some(&b'\\') {
        return None;
    }
    // `\\?\` et `\\.\` sont des préfixes de chemin Windows, `\\wsl$\` un montage local.
    let local = matches!(host, "?" | "." | "wsl$")
        || host.eq_ignore_ascii_case("wsl.localhost")
        || is_harmless_host(host);
    if local {
        return Some(Hit::Pass(slashes + host_len));
    }
    Some(Hit::mask(slashes, host_len, HOST_MARKER))
}

// --- Clés d'identité -----------------------------------------------------------------------

const fn is_value_end(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b'&' | b')' | b'}' | b']' | b'<' | b'>' | b'|'
        )
}

fn identity_marker(key: &str) -> Option<&'static str> {
    if USER_KEYS.iter().any(|k| eq_normalized_key(key, k)) {
        Some(USER_MARKER)
    } else if HOST_KEYS.iter().any(|k| eq_normalized_key(key, k))
        || HOST_KEY_SUFFIXES
            .iter()
            .any(|s| ends_with_normalized_key(key, s))
    {
        Some(HOST_MARKER)
    } else {
        None
    }
}

/// `USERNAME=…`, `"hostname": "…"`, `Host: …` : masque la valeur. Le séparateur doit suivre la
/// clé sans espace, ce qui écarte le code (`let host = …`).
fn match_identity_key(prev: Option<u8>, rest: &str) -> Option<Hit> {
    if prev.is_some_and(|b| matches!(b, b'-' | b'.')) {
        return None;
    }
    let bytes = rest.as_bytes();
    let key_len = run_len(bytes, 0, MAX_KEY_BYTES + 1, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
    });
    if key_len > MAX_KEY_BYTES {
        return None;
    }
    let key = rest.get(..key_len)?;
    let marker = identity_marker(key)?;
    let quote = prev.filter(|b| matches!(b, b'"' | b'\''));
    let mut pos = key_len;
    if quote.is_some() && bytes.get(pos).copied() == quote {
        pos += 1;
    }
    let separator = *bytes.get(pos)?;
    if separator != b'=' && separator != b':' {
        return None;
    }
    // `user: …` en clair est trop fréquent dans une phrase : on exige une clé entre guillemets
    // (JSON) ou en majuscules (environnement).
    let prose_like = marker == USER_MARKER
        && separator == b':'
        && quote.is_none()
        && key.bytes().any(|b| b.is_ascii_lowercase());
    if prose_like {
        return None;
    }
    pos += 1;
    pos += run_len(bytes, pos, usize::MAX, |b| b == b' ' || b == b'\t');
    if matches!(bytes.get(pos), Some(b'"' | b'\'')) {
        pos += 1;
    }
    let value_len = run_len(bytes, pos, usize::MAX, |b| !is_value_end(b));
    let value = rest.get(pos..pos + value_len)?;
    // Variable non résolue, gabarit ou valeur déjà masquée : rien à cacher.
    if value.is_empty() || value.starts_with(['$', '%', '[', '{', '(', '\\', '/']) {
        return None;
    }
    if marker == HOST_MARKER && is_harmless_host(value) {
        return Some(Hit::Pass(pos + value_len));
    }
    Some(Hit::mask(pos, value_len, marker))
}

// --- Adresses réseau -----------------------------------------------------------------------

fn is_hex_at(bytes: &[u8], pos: usize) -> bool {
    bytes.get(pos).is_some_and(u8::is_ascii_hexdigit)
}

/// Adresse MAC : six octets hexadécimaux séparés par `:` ou par `-`, ni plus ni moins (une
/// empreinte de clé `ab:cd:…` en compte seize).
fn match_mac(before: &str, rest: &str) -> Option<Hit> {
    const MAC_LEN: usize = 17;
    let bytes = rest.as_bytes();
    let separator = bytes.get(2).copied().filter(|b| matches!(b, b':' | b'-'))?;
    let follows_hex_group = before
        .strip_suffix(char::from(separator))
        .map(str::as_bytes)
        .is_some_and(|b| b.len() >= 2 && b.iter().rev().take(2).all(u8::is_ascii_hexdigit));
    if follows_hex_group {
        return None;
    }
    for group in 0..6 {
        let base = group * 3;
        if !is_hex_at(bytes, base) || !is_hex_at(bytes, base + 1) {
            return None;
        }
        if group < 5 && bytes.get(base + 2) != Some(&separator) {
            return None;
        }
    }
    let continues = match bytes.get(MAC_LEN) {
        Some(b) if is_word_byte(*b) => true,
        Some(b) if *b == separator => is_hex_at(bytes, MAC_LEN + 1),
        _ => false,
    };
    (!continues).then(|| Hit::mask(0, MAC_LEN, MAC_MARKER))
}

/// Longueur d'une adresse IPv4 en tête de `s` (quatre octets décimaux ≤ 255).
fn ipv4_len(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    for group in 0..4 {
        let digits = run_len(bytes, pos, 4, |b| b.is_ascii_digit());
        if digits == 0 || digits > 3 {
            return None;
        }
        let octet: u16 = s.get(pos..pos + digits)?.parse().ok()?;
        if octet > 255 {
            return None;
        }
        pos += digits;
        if group < 3 {
            if bytes.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    Some(pos)
}

/// Vrai quand le nombre à quatre composants qui suit est un numéro de version, pas une adresse :
/// `Chrome/131.0.0.0`, `libfoo-1.2.3.4`, `Version=4.0.0.0`.
fn is_version_context(before: &str) -> bool {
    let bytes = before.as_bytes();
    let last = bytes.last().copied();
    let second = bytes
        .len()
        .checked_sub(2)
        .and_then(|i| bytes.get(i))
        .copied();
    if matches!(last, Some(b'/' | b'-')) && second.is_some_and(|b| b.is_ascii_alphanumeric()) {
        return true;
    }
    let label = before.trim_end_matches([' ', '=', ':', '"', '\'', '(']);
    ends_with_ignore_ascii_case(label, "version")
}

fn match_ipv4(before: &str, rest: &str) -> Option<Hit> {
    if before.ends_with('.') {
        return None;
    }
    let len = ipv4_len(rest)?;
    let bytes = rest.as_bytes();
    // Ni suite alphanumérique, ni cinquième composant (OID, version longue).
    let continues = match bytes.get(len) {
        Some(b) if is_word_byte(*b) => true,
        Some(b'.') => bytes.get(len + 1).is_some_and(u8::is_ascii_digit),
        _ => false,
    };
    if continues || is_version_context(before) {
        return None;
    }
    if rest.get(..len).is_some_and(is_unroutable_ipv4) {
        return Some(Hit::Pass(len));
    }
    Some(Hit::mask(0, len, IP_MARKER))
}

/// Forme d'une adresse IPv6 : groupes hexadécimaux de 1 à 4 chiffres, au plus un `::`.
/// `v4_groups` compte les deux groupes d'une adresse IPv4 placée en fin d'adresse.
fn is_ipv6_shape(token: &str, v4_groups: usize) -> bool {
    let colons = token.bytes().filter(|b| *b == b':').count();
    if colons < 2 {
        return false;
    }
    let (head, tail, compressed) = match token.split_once("::") {
        Some((_, tail)) if tail.contains("::") => return false,
        Some((head, tail)) => (head, tail, true),
        None => (token, "", false),
    };
    let mut groups = v4_groups;
    for part in [head, tail] {
        if part.is_empty() {
            continue;
        }
        for group in part.split(':') {
            let valid =
                (1..=4).contains(&group.len()) && group.bytes().all(|b| b.is_ascii_hexdigit());
            if !valid {
                return false;
            }
            groups += 1;
        }
    }
    let shape_ok = if compressed { groups <= 7 } else { groups == 8 };
    // `db::add` est un chemin Rust : sans chiffre, on exige une adresse nettement plus longue.
    shape_ok && (v4_groups > 0 || colons >= 4 || token.bytes().any(|b| b.is_ascii_digit()))
}

fn match_ipv6(before: &str, rest: &str) -> Option<Hit> {
    if before
        .as_bytes()
        .last()
        .is_some_and(|b| is_word_byte(*b) || matches!(b, b':' | b'.'))
    {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut len = run_len(bytes, 0, MAX_IPV6_BYTES, |b| {
        b.is_ascii_hexdigit() || b == b':'
    });
    let mut v4_groups = 0usize;
    if bytes.get(len) == Some(&b'.') {
        // Adresse IPv4 en fin d'adresse : `::ffff:192.0.2.1`.
        let last_colon = rest.get(..len)?.rfind(':')?;
        let v4_len = ipv4_len(rest.get(last_colon + 1..)?)?;
        let prefix = rest.get(..=last_colon)?;
        let prefix = if prefix.ends_with("::") {
            prefix
        } else {
            prefix.strip_suffix(':')?
        };
        if !is_ipv6_shape(prefix, 2) {
            return None;
        }
        v4_groups = 2;
        len = last_colon + 1 + v4_len;
    } else if len >= 2 && bytes.get(len - 1) == Some(&b':') && bytes.get(len - 2) != Some(&b':') {
        // Un « : » final isolé appartient à la ponctuation de la phrase.
        len -= 1;
    }
    if bytes.get(len).is_some_and(|b| is_word_byte(*b)) {
        return None;
    }
    let token = rest.get(..len)?;
    if v4_groups == 0 && !is_ipv6_shape(token, 0) {
        return None;
    }
    if token == "::1" {
        return Some(Hit::Pass(len));
    }
    // Identifiant de zone : `fe80::1%eth0`.
    if bytes.get(len) == Some(&b'%') {
        let zone = run_len(bytes, len + 1, 16, |b| b.is_ascii_alphanumeric());
        if zone > 0 {
            len += 1 + zone;
        }
    }
    Some(Hit::mask(0, len, IP_MARKER))
}

// --- Noms d'hôte ---------------------------------------------------------------------------

fn is_machine_name(word: &str) -> bool {
    MACHINE_NAME_PREFIXES.iter().any(|prefix| {
        word.get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
            && word.get(prefix.len()..).is_some_and(|suffix| {
                suffix.len() >= MACHINE_NAME_MIN_SUFFIX
                    && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
                    && suffix.bytes().any(|b| b.is_ascii_digit())
            })
    })
}

/// Hôte interne (`nas.lan`, `build.corp`) ou nom de machine Windows cité hors d'une URL.
fn match_named_host(prev: Option<u8>, rest: &str) -> Option<Hit> {
    if prev.is_some_and(|b| matches!(b, b'.' | b'/' | b'\\' | b'-')) {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut len = run_len(bytes, 0, MAX_HOST_BYTES, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
    });
    while len > 0 && matches!(bytes.get(len - 1), Some(b'.' | b'-')) {
        len -= 1;
    }
    let word = rest.get(..len)?;
    if is_machine_name(word) {
        // `MACHINE\compte` : le compte suit le nom de machine.
        if bytes.get(len) == Some(&b'\\') {
            let account = run_len(bytes, len + 1, MAX_EMAIL_LOCAL_BYTES, |b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
            });
            if account > 0 {
                return Some(Hit::mask(0, len + 1 + account, HOST_USER_MARKER));
            }
        }
        return Some(Hit::mask(0, len, HOST_MARKER));
    }
    // Suivi de « ( » ou de « _ », c'est du code (`moment.local()`), pas un hôte.
    if matches!(bytes.get(len), Some(b'(' | b'_')) || is_harmless_host(word) {
        return None;
    }
    INTERNAL_HOST_SUFFIXES
        .iter()
        .any(|suffix| word.len() > suffix.len() && ends_with_ignore_ascii_case(word, suffix))
        .then(|| Hit::mask(0, len, HOST_MARKER))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrub(input: &str) -> String {
        scrub_private_details(input).text
    }

    /// Adresse de réseau local assemblée à l'exécution : aucun plan d'adressage dans le dépôt.
    fn lan_ip(last: u8) -> String {
        [192u8, 168, 1, last].map(|o| o.to_string()).join(".")
    }

    #[test]
    fn masks_ip_addresses_but_keeps_loopback_ports_and_versions() {
        let ip = lan_ip(20);
        let clean = scrub(&format!(
            "connexion à {ip}:7420 refusée, passerelle {gw}/24, écoute sur 127.0.0.1:7420 et 0.0.0.0",
            gw = lan_ip(1)
        ));
        assert_eq!(
            clean,
            "connexion à [IP]:7420 refusée, passerelle [IP]/24, écoute sur 127.0.0.1:7420 et 0.0.0.0"
        );
        // Numéros de version et OID : jamais des adresses.
        for kept in [
            "Chrome/131.0.0.0 Safari/537.36",
            "libssl-1.1.1.1 installé",
            "Version=4.0.0.0, Culture=neutral",
            "OID 1.3.6.1.4.1.311",
            "trimtab 1.8.1",
        ] {
            assert_eq!(scrub(kept), kept);
        }
        assert_eq!(
            scrub("X-Forwarded-For: 203.0.113.7, 198.51.100.2"),
            "X-Forwarded-For: [IP], [IP]"
        );
    }

    #[test]
    fn masks_ipv6_and_mac_without_touching_code_or_clock_times() {
        assert_eq!(
            scrub("inet6 fe80::1ff:fe23:4567:890a%eth0 scope link"),
            "inet6 [IP] scope link"
        );
        assert_eq!(
            scrub("pair 2001:db8::1: injoignable"),
            "pair [IP]: injoignable"
        );
        assert_eq!(scrub("mappée ::ffff:192.0.2.1 ok"), "mappée [IP] ok");
        assert_eq!(scrub("écoute sur [::1]:7420"), "écoute sur [::1]:7420");
        assert_eq!(
            scrub("ether 00:1a:2b:3c:4d:5e et 00-1A-2B-3C-4D-5E"),
            "ether [MAC] et [MAC]"
        );
        for kept in [
            "std::io::Error à 12:34:56",
            "db::add(x) puis Vec::<u8>::new()",
            "f64::EPSILON et <T>::default()",
            "empreinte SHA256:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89",
        ] {
            assert_eq!(scrub(kept), kept);
        }
    }

    #[test]
    fn masks_account_names_in_home_directories() {
        assert_eq!(
            scrub(r"panic at C:\Users\camille\src\trimtab\main.rs:12"),
            r"panic at C:\Users\[USER]\src\trimtab\main.rs:12"
        );
        assert_eq!(
            scrub(r#"{"path":"C:\\Users\\camille\\AppData\\x"}"#),
            r#"{"path":"C:\\Users\\[USER]\\AppData\\x"}"#
        );
        assert_eq!(
            scrub(r"C:\Users\Jean Dupont\Documents\a.txt"),
            r"C:\Users\[USER]\Documents\a.txt"
        );
        assert_eq!(
            scrub("/home/alice/.cargo/bin et /Users/bob/Library et /c/Users/Zoé/x"),
            "/home/[USER]/.cargo/bin et /Users/[USER]/Library et /c/Users/[USER]/x"
        );
        // Comptes génériques et chemins d'URL : conservés.
        for kept in [
            "/home/trimtab/.local/share",
            r"C:\Users\Public\Documents",
            "/home/runner/work/Trimtab",
            "https://api.github.com/users/octocat",
            "https://example.org/home/page",
        ] {
            assert_eq!(scrub(kept), kept);
        }
    }

    #[test]
    fn remembers_distinctive_accounts_and_masks_them_as_whole_words() {
        let first = scrub_private_details(concat!(
            r"C:\Users\camille\x puis /home/admin/y, /home/bob/z, /home/1000/w",
            "\nUSERNAME=m.durand\nLOGNAME=runner\nUSERDOMAIN=HOST\nwhoami → desktop-9k2jq4l\\Camille",
        ));
        // Retenus : comptes distinctifs, une seule fois. Écartés : mot technique, nom trop court,
        // identifiant numérique, compte générique, mot d'un marqueur.
        assert_eq!(first.accounts, ["camille", "m.durand"]);
        // `MACHINE\compte`, `DOMAINE\compte` et `compte@domaine` : seul le compte est retenu.
        assert_eq!(
            scrub_private_details(r"whoami → desktop-9k2jq4l\ludivine").accounts,
            ["ludivine"]
        );
        assert_eq!(
            scrub_private_details(concat!(
                r#"{"user": "ACME\\gaston"}"#,
                "\nUSERNAME=prunelle@acme.example"
            ))
            .accounts,
            ["gaston", "prunelle"]
        );
        // Nom en plusieurs mots : retenu en entier, puis mot par mot.
        assert_eq!(
            scrub_private_details(r"C:\Users\Jean Dupont\AppData").accounts,
            ["Jean Dupont", "Jean", "Dupont"]
        );

        let second = mask_known_accounts(
            "Poste de Camille (camille-portable), ticket de m.durand ; camilleri et x_camille restent.",
            &first.accounts,
        );
        assert_eq!(
            second.text,
            "Poste de [USER] ([USER]-portable), ticket de [USER] ; camilleri et x_camille restent."
        );
        assert_eq!(second.masked, 3);

        // Sans compte connu, ou sur un texte déjà masqué : rien ne change.
        assert_eq!(mask_known_accounts("Camille", &[]).text, "Camille");
        let again = mask_known_accounts(&second.text, &first.accounts);
        assert_eq!(
            (again.text.as_str(), again.masked),
            (second.text.as_str(), 0)
        );

        // Le compte le plus long l'emporte, et la liste reste bornée.
        let mut known = Vec::new();
        for name in ["jean", "Jean Dupont", "JEAN", "  ", "root"] {
            remember_account(&mut known, name);
        }
        assert_eq!(known, ["jean", "Jean Dupont", "Dupont"]);
        assert_eq!(
            mask_known_accounts("jean dupont, puis Jean, puis M. Dupont.", &known).text,
            "[USER], puis [USER], puis M. [USER]."
        );
        for n in 0..20 {
            remember_account(&mut known, &format!("compte{n}"));
        }
        assert_eq!(known.len(), MAX_KNOWN_ACCOUNTS);
    }

    #[test]
    fn masks_hosts_in_urls_unless_local_or_public() {
        assert_eq!(
            scrub("POST https://trimtab.acme-corp.fr:8443/v1/system/reports → 500"),
            "POST https://[HOST]:8443/v1/system/reports → 500"
        );
        assert_eq!(
            scrub(&format!("http://{}:7420/mcp", lan_ip(55))),
            "http://[IP]:7420/mcp"
        );
        assert_eq!(
            scrub("postgres://[REDACTED]@db-prod-01:5432/app"),
            "postgres://[REDACTED]@[HOST]:5432/app"
        );
        for kept in [
            "http://localhost:7420/healthz",
            "http://127.0.0.1:7420/mcp",
            "http://qdrant:6333/collections",
            "https://github.com/CloudToDoor/Trimtab-Community/issues/12",
            "https://raw.githubusercontent.com/o/r/main/x",
            "https://docs.rs/axum/latest",
            "file:///tmp/trimtab-work/x",
        ] {
            assert_eq!(scrub(kept), kept);
        }
    }

    #[test]
    fn masks_internal_hosts_machine_names_and_identity_keys() {
        assert_eq!(
            scrub("ping nas.lan puis build-01.acme.internal:8080."),
            "ping [HOST] puis [HOST]:8080."
        );
        assert_eq!(
            scrub(r"whoami → desktop-9k2jq4l\camille sur DESKTOP-9K2JQ4L"),
            r"whoami → [HOST]\[USER] sur [HOST]"
        );
        assert_eq!(
            scrub(r"copie vers \\srv-fichiers\partage\x"),
            r"copie vers \\[HOST]\partage\x"
        );
        assert_eq!(
            scrub("USERNAME=camille\nCOMPUTERNAME=PC-SALON\nHost: trimtab.exemple.fr:7420"),
            "USERNAME=[USER]\nCOMPUTERNAME=[HOST]\nHost: [HOST]"
        );
        assert_eq!(
            scrub(r#"{"hostname": "srv-01", "user": "alice", "X-Forwarded-Host": "a.b.fr"}"#),
            r#"{"hostname": "[HOST]", "user": "[USER]", "X-Forwarded-Host": "[HOST]"}"#
        );
        // Code, fichiers, variables non résolues et hôtes locaux : conservés.
        for kept in [
            "let host = req.host();",
            "moment.local() et .env.local",
            ".claude/settings.local.json",
            "Host: localhost:7420",
            "USER=$USER et HOSTNAME=%COMPUTERNAME%",
            "en tant que user: ouvre la page",
            r"\\?\D:\src\trimtab\src\main.rs",
            "host.docker.internal:6333",
        ] {
            assert_eq!(scrub(kept), kept);
        }
    }

    #[test]
    fn masks_email_addresses_but_not_package_versions_or_git_remotes() {
        assert_eq!(
            scrub("auteur: Alice <alice.martin+dev@exemple.fr>, cc bob@corp.example"),
            "auteur: Alice <[EMAIL]>, cc [EMAIL]"
        );
        assert_eq!(
            scrub("git@github.com:CloudToDoor/Trimtab-Community.git"),
            "git@github.com:CloudToDoor/Trimtab-Community.git"
        );
        assert_eq!(
            scrub("git@forge.lan:moi/depot.git"),
            "git@[HOST]:moi/depot.git"
        );
        for kept in ["lodash@4.17.21", "pkg@latest", "@scope/paquet", "a@b.T"] {
            assert_eq!(scrub(kept), kept);
        }
    }

    #[test]
    fn counts_masks_and_never_splits_utf8() {
        let ip = lan_ip(9);
        let out = scrub_private_details(&format!("é→{ip} ✓ /home/zoé/x ✓ a@b.fr"));
        assert_eq!(out.text, "é→[IP] ✓ /home/[USER]/x ✓ [EMAIL]");
        assert_eq!(out.masked, 3);
        assert_eq!(scrub_private_details("").masked, 0);
        // Texte déjà masqué : aucun marqueur n'est compté deux fois.
        let again = scrub_private_details(&out.text);
        assert_eq!(again.text, out.text);
        assert_eq!(again.masked, 0);
    }
}
