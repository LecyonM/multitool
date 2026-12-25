//! Filtre d'affichage, dans l'esprit de Wireshark mais en français et plus tolérant.
//!
//! Exemples : `tcp`, `dns`, `ip.addr == 192.168.1.10`, `ip.src == 10.0.0.0/8 and port == 443`,
//! `not arp`, `len > 1000`, `name contains "google"`, `"mot de passe"` (recherche libre).

use std::net::IpAddr;

use super::model::Summary;

use multitool_core::i18n::tr;
use multitool_core::tf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Proto(String),
    Cmp { field: Field, op: Op, value: String },
    Text(String),
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    IpAddr,
    IpSrc,
    IpDst,
    Port,
    SrcPort,
    DstPort,
    Mac,
    MacSrc,
    MacDst,
    Len,
    Proto,
    Info,
    Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    Contains,
}

const PROTOCOLS: [&str; 22] = [
    "eth", "vlan", "ip", "ipv4", "ipv6", "arp", "icmp", "icmpv6", "tcp", "udp", "dns", "mdns", "llmnr", "dhcp", "http", "tls", "ssh", "quic", "ssdp", "ntp", "icmp_any", "ssl",
];

/// Champ désigné par son nom (`ip.addr`, `tcp.port`, `len`…), insensible à la casse ; `None` si le nom est inconnu.
fn field_of(name: &str) -> Option<Field> {
    Some(match name.to_lowercase().as_str() {
        "ip.addr" | "addr" | "ipv6.addr" => Field::IpAddr,
        "ip.src" | "src" | "ipv6.src" => Field::IpSrc,
        "ip.dst" | "dst" | "ipv6.dst" => Field::IpDst,
        "port" | "tcp.port" | "udp.port" => Field::Port,
        "srcport" | "tcp.srcport" | "udp.srcport" | "sport" => Field::SrcPort,
        "dstport" | "tcp.dstport" | "udp.dstport" | "dport" => Field::DstPort,
        "eth.addr" | "mac" => Field::Mac,
        "eth.src" | "mac.src" => Field::MacSrc,
        "eth.dst" | "mac.dst" => Field::MacDst,
        "len" | "length" | "frame.len" => Field::Len,
        "proto" | "protocol" => Field::Proto,
        "info" => Field::Info,
        "name" | "host" | "dns.qry.name" | "http.host" | "tls.sni" | "tls.handshake.extensions_server_name" => Field::Name,
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Quoted(String),
    Op(Op),
    And,
    Or,
    Not,
    Open,
    Close,
}

/// Découpe le filtre en mots, textes entre guillemets, opérateurs et parenthèses ; erreur si un guillemet reste ouvert.
fn tokenize(text: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            c if c.is_whitespace() => i += 1,
            '(' => {
                tokens.push(Token::Open);
                i += 1;
            }
            ')' => {
                tokens.push(Token::Close);
                i += 1;
            }
            '"' | '\'' => {
                let end = chars[i + 1..].iter().position(|x| *x == c).ok_or(tr("guillemet non fermé", "unclosed quote"))?;
                tokens.push(Token::Quoted(chars[i + 1..i + 1 + end].iter().collect()));
                i += end + 2;
            }
            '&' if next == Some('&') => {
                tokens.push(Token::And);
                i += 2;
            }
            '|' if next == Some('|') => {
                tokens.push(Token::Or);
                i += 2;
            }
            '=' if next == Some('=') => {
                tokens.push(Token::Op(Op::Eq));
                i += 2;
            }
            '!' if next == Some('=') => {
                tokens.push(Token::Op(Op::Ne));
                i += 2;
            }
            '>' | '<' => {
                let eq = next == Some('=');
                tokens.push(Token::Op(match (c, eq) {
                    ('>', true) => Op::Ge,
                    ('>', false) => Op::Gt,
                    ('<', true) => Op::Le,
                    _ => Op::Lt,
                }));
                i += if eq { 2 } else { 1 };
            }
            '!' => {
                tokens.push(Token::Not);
                i += 1;
            }
            '=' | '~' => {
                tokens.push(Token::Op(if c == '=' { Op::Eq } else { Op::Contains }));
                i += 1;
            }
            _ => {
                let start = i;
                while i < chars.len() && !chars[i].is_whitespace() && !matches!(chars[i], '(' | ')' | '"' | '\'' | '<' | '>' | '=' | '~') && !(chars[i] == '!' && chars.get(i + 1) == Some(&'=')) && !(matches!(chars[i], '&' | '|') && chars.get(i + 1) == Some(&chars[i])) {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                tokens.push(match word.to_lowercase().as_str() {
                    "and" | "et" => Token::And,
                    "or" | "ou" => Token::Or,
                    "not" | "non" => Token::Not,
                    "contains" | "contient" | "matches" => Token::Op(Op::Contains),
                    "eq" => Token::Op(Op::Eq),
                    "ne" => Token::Op(Op::Ne),
                    "gt" => Token::Op(Op::Gt),
                    "lt" => Token::Op(Op::Lt),
                    "ge" => Token::Op(Op::Ge),
                    "le" => Token::Op(Op::Le),
                    _ => Token::Word(word),
                });
            }
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    /// Jeton courant, sans avancer.
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    /// Niveau le moins prioritaire de la grammaire : termes reliés par `or` / `||`.
    fn or(&mut self) -> Result<Expr, String> {
        let mut left = self.and()?;
        while self.peek() == Some(&Token::Or) {
            self.pos += 1;
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    /// Termes reliés par `and` / `&&` ; deux termes côte à côte valent aussi « et ».
    fn and(&mut self) -> Result<Expr, String> {
        let mut left = self.not()?;
        // Deux termes côte à côte valent « et ».
        while matches!(self.peek(), Some(Token::And | Token::Word(_) | Token::Quoted(_) | Token::Not | Token::Open)) {
            if self.peek() == Some(&Token::And) {
                self.pos += 1;
            }
            left = Expr::And(Box::new(left), Box::new(self.not()?));
        }
        Ok(left)
    }

    /// Négation `not` / `!` (peut se répéter), sinon un terme simple.
    fn not(&mut self) -> Result<Expr, String> {
        if self.peek() == Some(&Token::Not) {
            self.pos += 1;
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.primary()
    }

    /// Terme simple : expression entre parenthèses, nom de protocole, texte à chercher ou comparaison `champ opérateur valeur`.
    fn primary(&mut self) -> Result<Expr, String> {
        let token = self.peek().cloned().ok_or(tr("filtre incomplet", "incomplete filter"))?;
        self.pos += 1;
        match token {
            Token::Open => {
                let inner = self.or()?;
                if self.peek() != Some(&Token::Close) {
                    return Err(tr("parenthèse non fermée", "unclosed parenthesis").into());
                }
                self.pos += 1;
                Ok(inner)
            }
            Token::Quoted(text) => Ok(Expr::Text(text)),
            Token::Word(word) => {
                if let Some(Token::Op(op)) = self.peek().cloned() {
                    let field = field_of(&word).ok_or_else(|| tf!("champ « {word} » inconnu (essayez ip.addr, port, len, name, info, proto)", "unknown field “{word}” (try ip.addr, port, len, name, info, proto)"))?;
                    self.pos += 1;
                    let value = match self.peek().cloned() {
                        Some(Token::Word(v) | Token::Quoted(v)) => v,
                        _ => return Err(tf!("valeur manquante après « {word} »", "missing value after “{word}”")),
                    };
                    self.pos += 1;
                    validate(field, op, &value)?;
                    return Ok(Expr::Cmp { field, op, value });
                }
                let lower = word.to_lowercase();
                if PROTOCOLS.contains(&lower.as_str()) {
                    Ok(Expr::Proto(lower))
                } else {
                    Ok(Expr::Text(word))
                }
            }
            other => Err(tf!("{} inattendu", "unexpected {}", match other {
                Token::Close => "« ) »",
                Token::Op(_) => tr("opérateur", "operator"),
                _ => tr("élément", "item"),
            })),
        }
    }
}

/// Vérifie qu'une valeur convient au champ (nombre pour un port ou une longueur, adresse ou réseau CIDR pour une IP).
fn validate(field: Field, op: Op, value: &str) -> Result<(), String> {
    match field {
        Field::Port | Field::SrcPort | Field::DstPort | Field::Len if op != Op::Contains => {
            value.parse::<u64>().map(|_| ()).map_err(|_| tf!("« {value} » n'est pas un nombre", "“{value}” is not a number"))
        }
        Field::IpAddr | Field::IpSrc | Field::IpDst if op != Op::Contains => {
            if cidr(value).is_some() || value.parse::<IpAddr>().is_ok() {
                Ok(())
            } else {
                Err(tf!("« {value} » n'est pas une adresse IP (ex. 192.168.1.10 ou 10.0.0.0/8)", "“{value}” is not an IP address (e.g. 192.168.1.10 or 10.0.0.0/8)"))
            }
        }
        _ => Ok(()),
    }
}

/// `10.0.0.0/8` -> (adresse, longueur du préfixe).
fn cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = text.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    (len <= if addr.is_ipv4() { 32 } else { 128 }).then_some((addr, len))
}

/// Vrai si l'adresse est celle indiquée ou appartient au réseau CIDR indiqué (IPv4 ou IPv6).
fn ip_in(ip: IpAddr, spec: &str) -> bool {
    if let Some((net, len)) = cidr(spec) {
        return match (ip, net) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        };
    }
    spec.parse::<IpAddr>().is_ok_and(|other| other == ip)
}

/// Compare deux nombres avec l'opérateur donné.
fn num(op: Op, left: u64, right: u64) -> bool {
    match op {
        Op::Eq => left == right,
        Op::Ne => left != right,
        Op::Gt => left > right,
        Op::Lt => left < right,
        Op::Ge => left >= right,
        Op::Le => left <= right,
        Op::Contains => left.to_string().contains(&right.to_string()),
    }
}

/// Recherche de texte sans tenir compte des majuscules.
fn contains(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter(Expr);

impl Filter {
    /// Lit un filtre d'affichage (syntaxe proche de Wireshark) ; un texte vide laisse tout passer. Les erreurs sont en français.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.trim().is_empty() {
            return Ok(Filter(Expr::All));
        }
        let tokens = tokenize(text).map_err(|e| tf!("Filtre invalide : {e}", "Invalid filter: {e}"))?;
        let mut parser = Parser { tokens, pos: 0 };
        let expr = parser.or().map_err(|e| tf!("Filtre invalide : {e}", "Invalid filter: {e}"))?;
        if parser.pos < parser.tokens.len() {
            return Err(tr("Filtre invalide : élément inattendu à la fin", "Invalid filter: unexpected item at the end").into());
        }
        Ok(Filter(expr))
    }

    /// Vrai si le paquet résumé passe le filtre.
    pub fn matches(&self, s: &Summary) -> bool {
        eval(&self.0, s)
    }
}

/// Évalue récursivement l'expression pour un paquet.
fn eval(expr: &Expr, s: &Summary) -> bool {
    match expr {
        Expr::All => true,
        Expr::Or(a, b) => eval(a, s) || eval(b, s),
        Expr::And(a, b) => eval(a, s) && eval(b, s),
        Expr::Not(a) => !eval(a, s),
        Expr::Proto(p) => s.facts.has(p) || (p == "ssl" && s.facts.has("tls")) || s.proto.eq_ignore_ascii_case(p),
        Expr::Text(t) => {
            contains(&s.info, t)
                || contains(&s.src, t)
                || contains(&s.dst, t)
                || contains(&s.proto, t)
                || s.facts.names.iter().any(|n| contains(n, t))
        }
        Expr::Cmp { field, op, value } => cmp(*field, *op, value, s),
    }
}

/// Évalue une comparaison `champ opérateur valeur` sur un paquet ; `!=` signifie qu'aucune des deux adresses ne correspond.
fn cmp(field: Field, op: Op, value: &str, s: &Summary) -> bool {
    let negate = op == Op::Ne;
    // « != » signifie « aucune des deux adresses ne vaut » (comme le Wireshark moderne).
    let ip_any = |ips: &[Option<IpAddr>]| ips.iter().flatten().any(|ip| ip_in(*ip, value) || (op == Op::Contains && contains(&ip.to_string(), value)));
    match field {
        Field::IpAddr => ip_any(&[s.facts.ip_src, s.facts.ip_dst]) != negate,
        Field::IpSrc => ip_any(&[s.facts.ip_src]) != negate,
        Field::IpDst => ip_any(&[s.facts.ip_dst]) != negate,
        Field::Port | Field::SrcPort | Field::DstPort => {
            let ports: Vec<u16> = match field {
                Field::Port => [s.facts.sport, s.facts.dport].into_iter().flatten().collect(),
                Field::SrcPort => s.facts.sport.into_iter().collect(),
                _ => s.facts.dport.into_iter().collect(),
            };
            let Ok(n) = value.parse::<u64>() else { return false };
            if op == Op::Ne {
                !ports.is_empty() && ports.iter().all(|p| u64::from(*p) != n)
            } else {
                ports.iter().any(|p| num(op, u64::from(*p), n))
            }
        }
        Field::Mac | Field::MacSrc | Field::MacDst => {
            let text = |m: Option<[u8; 6]>| m.map(|m| super::model::mac_text(&m)).unwrap_or_default();
            let (a, b) = (text(s.facts.mac_src), text(s.facts.mac_dst));
            let hit = |m: &str| !m.is_empty() && if op == Op::Contains { contains(m, value) } else { m.eq_ignore_ascii_case(value) };
            match field {
                Field::Mac => (hit(&a) || hit(&b)) != negate,
                Field::MacSrc => hit(&a) != negate,
                _ => hit(&b) != negate,
            }
        }
        Field::Len => value.parse::<u64>().is_ok_and(|n| num(op, u64::from(s.len), n)),
        Field::Proto => match op {
            Op::Contains => contains(&s.proto, value),
            _ => s.proto.eq_ignore_ascii_case(value) != negate,
        },
        Field::Info => match op {
            Op::Eq => s.info.eq_ignore_ascii_case(value),
            Op::Ne => !s.info.eq_ignore_ascii_case(value),
            _ => contains(&s.info, value),
        },
        Field::Name => match op {
            Op::Eq => s.facts.names.iter().any(|n| n.eq_ignore_ascii_case(value)),
            Op::Ne => !s.facts.names.iter().any(|n| n.eq_ignore_ascii_case(value)),
            _ => s.facts.names.iter().any(|n| contains(n, value)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::model::Facts;
    use super::*;

    fn packet() -> Summary {
        Summary {
            src: "192.168.1.10".into(),
            dst: "93.184.216.34".into(),
            proto: "TLS".into(),
            info: "TLS 1.3 Client Hello (SNI : www.example.org)".into(),
            len: 517,
            facts: Facts {
                protos: vec!["eth", "ip", "ipv4", "tcp", "tls"],
                ip_src: Some("192.168.1.10".parse().unwrap()),
                ip_dst: Some("93.184.216.34".parse().unwrap()),
                sport: Some(50000),
                dport: Some(443),
                mac_src: Some([0xaa, 0xbb, 0xcc, 0, 0, 1]),
                mac_dst: Some([0, 1, 2, 3, 4, 5]),
                names: vec!["www.example.org".into()],
                transport: Some("tcp"),
            },
        }
    }

    fn yes(f: &str) -> bool {
        Filter::parse(f).unwrap_or_else(|e| panic!("{f}: {e}")).matches(&packet())
    }

    #[test]
    fn protocol_names_filter_by_layer() {
        assert!(yes("tcp") && yes("tls") && yes("ip") && yes("TCP"));
        assert!(!yes("udp") && !yes("dns") && !yes("arp"));
        assert!(yes("") && yes("  "));
    }

    #[test]
    fn addresses_ports_and_lengths() {
        assert!(yes("ip.addr == 192.168.1.10") && yes("ip.addr == 93.184.216.34"));
        assert!(yes("ip.src == 192.168.1.0/24") && !yes("ip.dst == 192.168.1.0/24"));
        assert!(yes("ip.addr == 10.0.0.0/8 or ip.addr == 93.0.0.0/8"));
        assert!(yes("port == 443") && yes("port == 50000") && !yes("port == 80"));
        assert!(yes("dstport == 443") && !yes("srcport == 443"));
        assert!(yes("port != 80") && !yes("port != 443"));
        assert!(yes("len > 500") && !yes("len > 600") && yes("len <= 517") && yes("frame.len >= 517"));
        assert!(yes("eth.src == AA:BB:CC:00:00:01") && !yes("eth.dst == aa:bb:cc:00:00:01") && yes("mac == 00:01:02:03:04:05"));
        assert!(yes("ip.addr != 1.2.3.4") && !yes("ip.addr != 192.168.1.10"));
    }

    #[test]
    fn logic_operators_and_parentheses() {
        assert!(yes("tcp and port == 443") && yes("tcp && port == 443") && yes("tcp et port == 443"));
        assert!(!yes("tcp and port == 80") && yes("udp or tls") && yes("udp || tls"));
        assert!(yes("not udp") && yes("!udp") && !yes("not tcp") && yes("non arp"));
        assert!(yes("(udp or tcp) and not arp") && !yes("(udp or arp) and tcp"));
        assert!(yes("tcp port == 443"), "deux termes côte à côte = et");
    }

    #[test]
    fn text_and_name_searches_ignore_case() {
        assert!(yes("name contains EXAMPLE") && yes("tls.sni == www.example.org") && !yes("name contains google"));
        assert!(yes("info contains \"client hello\"") && yes("\"Client Hello\"") && yes("example") && !yes("google"));
        assert!(yes("proto == tls") && yes("proto contains t") && !yes("proto == dns"));
        assert!(yes("host ~ example") && yes("name contient example"));
    }

    #[test]
    fn invalid_filters_give_readable_errors() {
        for (bad, hint) in [
            ("foo.bar == 3", "champ « foo.bar » inconnu"),
            ("port == abc", "pas un nombre"),
            ("ip.addr == 999.1.1.1", "pas une adresse IP"),
            ("(tcp", "parenthèse non fermée"),
            ("tcp and", "incomplet"),
            ("\"ouvert", "guillemet"),
            ("port ==", "valeur manquante"),
            ("tcp )", "inattendu"),
        ] {
            let error = Filter::parse(bad).unwrap_err();
            assert!(error.starts_with("Filtre invalide") && error.contains(hint), "{bad} -> {error}");
        }
    }

    #[test]
    fn ipv6_prefixes_work() {
        let mut p = packet();
        p.facts.ip_src = Some("fe80::1".parse().unwrap());
        assert!(Filter::parse("ip.src == fe80::/10").unwrap().matches(&p));
        assert!(!Filter::parse("ip.src == 2001:db8::/32").unwrap().matches(&p));
    }
}
