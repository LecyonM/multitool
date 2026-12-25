//! Règles personnalisées du Vérificateur de fichiers : un sous-ensemble du langage YARA (chaînes de texte, octets avec jokers,
//! expressions régulières, conditions logiques) et une liste d'empreintes connues.
//!
//! ```text
//! rule Mon_Outil_Interne {
//!   meta:
//!     severity = "high"          // critical, high, medium, low (ou critique, élevée, moyenne, faible)
//!     description = "Outil d'administration à ne pas laisser traîner"
//!   strings:
//!     $a = "PsExec" nocase
//!     $b = { 4D 5A ?? 00 }
//!     $c = /https?:\/\/[a-z0-9.]+\.onion/i
//!   condition:
//!     $a and ($b or $c) and filesize < 5MB
//! }
//! ```
//!
//! Les règles ne lisent que le contenu : elles ne l'exécutent jamais. Les mots-clés YARA en anglais (`rule`, `meta`,
//! `strings`, `condition`, `and`, `or`, `not`, `of`, `them`, `any`, `all`, `filesize`) sont acceptés ; `règle`, `chaînes`,
//! `gravité`, `conseil` le sont aussi.

use multitool_core::i18n::tr;
use multitool_core::tf;
use regex::bytes::{Regex, RegexBuilder};

use super::model::{Finding, Level};
use super::Hashes;

/// Nombre maximal de règles et taille maximale du texte (pour que la saisie reste raisonnable).
pub const MAX_RULES: usize = 50;
pub const MAX_RULES_TEXT: usize = 64 * 1024;
/// Au-delà, on arrête de compter les occurrences d'une même chaîne.
const COUNT_CAP: usize = 10_000;

// ---------------------------------------------------------------------------------------------------------------------
// Analyse lexicale
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    /// `$nom`, éventuellement suivi d'une `*` (préfixe).
    StrId(String),
    /// `#nom` : nombre d'occurrences.
    CountId(String),
    Num(u64),
    Str(Vec<u8>),
    Regex(String, String),
    Hex(Vec<Option<u8>>),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Colon,
    Comma,
    Assign,
    Cmp(Op),
}

type Spanned = (Tok, usize);

/// Découpe le texte d'une règle en jetons, chacun avec son numéro de ligne.
fn lex(text: &str) -> Result<Vec<Spanned>, String> {
    Lexer { chars: text.chars().collect(), i: 0, line: 1, out: Vec::new() }.run()
}

/// Lecteur caractère par caractère : `i` est la position, `line` la ligne courante.
struct Lexer {
    chars: Vec<char>,
    i: usize,
    line: usize,
    out: Vec<Spanned>,
}

impl Lexer {
    /// Caractère situé `offset` positions après la position courante.
    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.i + offset).copied()
    }

    /// Jeton d'un ou deux caractères, sans contenu : on l'ajoute et on avance de `len`.
    fn simple(&mut self, token: Tok, len: usize) {
        self.out.push((token, self.line));
        self.i += len;
    }

    /// Erreur préfixée par le numéro de ligne.
    fn error<T>(&self, message: impl std::fmt::Display) -> Result<T, String> {
        Err(tf!("ligne {} : {message}", "line {}: {message}", self.line))
    }

    fn run(mut self) -> Result<Vec<Spanned>, String> {
        while let Some(c) = self.peek(0) {
            // Après « = », un « / » ouvre une expression régulière et un « { » un motif hexadécimal.
            let after_assign = matches!(self.out.last(), Some((Tok::Assign, _)));
            match c {
                '\n' => {
                    self.line += 1;
                    self.i += 1;
                }
                c if c.is_whitespace() => self.i += 1,
                '/' if !after_assign && self.peek(1) == Some('/') => self.line_comment(),
                '/' if !after_assign && self.peek(1) == Some('*') => self.block_comment()?,
                '/' if after_assign => self.regex()?,
                '"' => self.string()?,
                '{' if after_assign => self.hex_pattern()?,
                '{' => self.simple(Tok::LBrace, 1),
                '}' => self.simple(Tok::RBrace, 1),
                '(' => self.simple(Tok::LParen, 1),
                ')' => self.simple(Tok::RParen, 1),
                ':' => self.simple(Tok::Colon, 1),
                ',' => self.simple(Tok::Comma, 1),
                '=' if self.peek(1) == Some('=') => self.simple(Tok::Cmp(Op::Eq), 2),
                '=' => self.simple(Tok::Assign, 1),
                '!' if self.peek(1) == Some('=') => self.simple(Tok::Cmp(Op::Ne), 2),
                '<' | '>' => self.comparison(c),
                '$' | '#' => self.reference(c)?,
                c if c.is_ascii_digit() => self.number(c)?,
                c if c.is_alphabetic() || c == '_' => self.identifier(),
                other => return self.error(tf!("caractère « {other} » inattendu", "unexpected character “{other}”")),
            }
        }
        Ok(self.out)
    }

    /// `// …` jusqu'à la fin de la ligne.
    fn line_comment(&mut self) {
        while self.peek(0).is_some_and(|c| c != '\n') {
            self.i += 1;
        }
    }

    /// `/* … */`, éventuellement sur plusieurs lignes.
    fn block_comment(&mut self) -> Result<(), String> {
        self.i += 2;
        loop {
            match self.peek(0) {
                None => return self.error(tr("commentaire /* … */ jamais refermé", "comment /* … */ never closed")),
                Some('*') if self.peek(1) == Some('/') => {
                    self.i += 2;
                    return Ok(());
                }
                Some('\n') => {
                    self.line += 1;
                    self.i += 1;
                }
                Some(_) => self.i += 1,
            }
        }
    }

    /// `/motif/drapeaux` (après un « = »).
    fn regex(&mut self) -> Result<(), String> {
        let mut pattern = String::new();
        self.i += 1;
        loop {
            match self.peek(0) {
                None | Some('\n') => return self.error(tr("expression régulière jamais refermée par « / »", "regular expression never closed by “/”")),
                Some('\\') if self.peek(1) == Some('/') => {
                    pattern.push('/');
                    self.i += 2;
                }
                Some('\\') => {
                    pattern.push('\\');
                    if let Some(next) = self.peek(1) {
                        pattern.push(next);
                    }
                    self.i += 2;
                }
                Some('/') => {
                    self.i += 1;
                    break;
                }
                Some(other) => {
                    pattern.push(other);
                    self.i += 1;
                }
            }
        }
        let mut flags = String::new();
        while let Some(f) = self.peek(0).filter(|f| f.is_ascii_alphabetic()) {
            flags.push(f);
            self.i += 1;
        }
        self.out.push((Tok::Regex(pattern, flags), self.line));
        Ok(())
    }

    /// `"texte"` avec les séquences `\"`, `\\`, `\n`, `\r`, `\t` et `\xNN` ; le résultat est une suite d'octets.
    fn string(&mut self) -> Result<(), String> {
        let mut bytes = Vec::new();
        self.i += 1;
        loop {
            match self.peek(0) {
                None | Some('\n') => return self.error(tr("chaîne entre guillemets jamais refermée", "quoted string never closed")),
                Some('"') => {
                    self.i += 1;
                    break;
                }
                Some('\\') => {
                    let Some(next) = self.peek(1) else { return self.error(tr("séquence « \\ » incomplète", "incomplete “\\” sequence")) };
                    match next {
                        '"' => bytes.push(b'"'),
                        '\\' => bytes.push(b'\\'),
                        'n' => bytes.push(b'\n'),
                        'r' => bytes.push(b'\r'),
                        't' => bytes.push(b'\t'),
                        'x' => {
                            let hi = self.peek(2).and_then(|c| c.to_digit(16));
                            let lo = self.peek(3).and_then(|c| c.to_digit(16));
                            let (Some(hi), Some(lo)) = (hi, lo) else {
                                return self.error(tr("« \\x » doit être suivi de deux chiffres hexadécimaux", "“\\x” must be followed by two hexadecimal digits"));
                            };
                            bytes.push((hi * 16 + lo) as u8);
                            self.i += 2;
                        }
                        other => return self.error(tf!("séquence « \\{other} » inconnue dans une chaîne", "unknown sequence “\\{other}” in a string")),
                    }
                    self.i += 2;
                }
                Some(other) => {
                    let mut buffer = [0u8; 4];
                    bytes.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
                    self.i += 1;
                }
            }
        }
        self.out.push((Tok::Str(bytes), self.line));
        Ok(())
    }

    /// `{ 4D 5A ?? 00 }` (après un « = »), éventuellement sur plusieurs lignes.
    fn hex_pattern(&mut self) -> Result<(), String> {
        let mut content = String::new();
        self.i += 1;
        loop {
            match self.peek(0) {
                None => return self.error(tr("motif hexadécimal jamais refermé par « } »", "hexadecimal pattern never closed by “}”")),
                Some('}') => {
                    self.i += 1;
                    break;
                }
                Some('\n') => {
                    self.line += 1;
                    self.i += 1;
                }
                Some(other) => {
                    content.push(other);
                    self.i += 1;
                }
            }
        }
        match parse_hex(&content) {
            Ok(bytes) => self.out.push((Tok::Hex(bytes), self.line)),
            Err(e) => return self.error(e),
        }
        Ok(())
    }

    /// `<`, `<=`, `>` ou `>=`.
    fn comparison(&mut self, c: char) {
        let or_equal = self.peek(1) == Some('=');
        let op = match (c, or_equal) {
            ('<', false) => Op::Lt,
            ('<', true) => Op::Le,
            ('>', false) => Op::Gt,
            _ => Op::Ge,
        };
        self.simple(Tok::Cmp(op), if or_equal { 2 } else { 1 });
    }

    /// `$nom` (chaîne, avec `$nom*` pour un préfixe) ou `#nom` (nombre d'occurrences).
    fn reference(&mut self, c: char) -> Result<(), String> {
        self.i += 1;
        let start = self.i;
        while self.peek(0).is_some_and(|c| c.is_alphanumeric() || c == '_') {
            self.i += 1;
        }
        let mut name: String = self.chars[start..self.i].iter().collect();
        if c == '$' && self.peek(0) == Some('*') {
            name.push('*');
            self.i += 1;
        }
        if name.is_empty() {
            return self.error(tf!("nom de chaîne manquant après « {c} »", "string name missing after “{c}”"));
        }
        self.out.push((if c == '$' { Tok::StrId(name) } else { Tok::CountId(name) }, self.line));
        Ok(())
    }

    /// Nombre décimal ou `0x…`, avec le suffixe `KB` ou `MB`.
    fn number(&mut self, first: char) -> Result<(), String> {
        let start = self.i;
        let hex = first == '0' && matches!(self.peek(1), Some('x' | 'X'));
        if hex {
            self.i += 2;
        }
        while self.peek(0).is_some_and(|c| c.is_ascii_hexdigit() && (hex || c.is_ascii_digit())) {
            self.i += 1;
        }
        let digits: String = self.chars[start..self.i].iter().collect();
        let parsed = if hex { u64::from_str_radix(&digits[2..], 16) } else { digits.parse::<u64>() };
        let Ok(value) = parsed else { return self.error(tf!("nombre « {digits} » invalide", "invalid number “{digits}”")) };
        let multiplier = match (self.peek(0), self.peek(1)) {
            (Some('K' | 'k'), Some('B' | 'b')) => {
                self.i += 2;
                1024
            }
            (Some('M' | 'm'), Some('B' | 'b')) => {
                self.i += 2;
                1024 * 1024
            }
            _ => 1,
        };
        let Some(value) = value.checked_mul(multiplier) else { return self.error(tf!("nombre « {digits} » trop grand", "number “{digits}” too large")) };
        self.out.push((Tok::Num(value), self.line));
        Ok(())
    }

    /// Mot-clé ou nom (lettres, chiffres et « _ »).
    fn identifier(&mut self) {
        let start = self.i;
        while self.peek(0).is_some_and(|c| c.is_alphanumeric() || c == '_') {
            self.i += 1;
        }
        self.out.push((Tok::Ident(self.chars[start..self.i].iter().collect()), self.line));
    }
}

/// Octets d'un motif `{ 4D 5A ?? 00 }` ; `None` pour un joker.
fn parse_hex(content: &str) -> Result<Vec<Option<u8>>, String> {
    let compact: Vec<char> = content.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(tr("motif hexadécimal vide", "empty hexadecimal pattern").into());
    }
    if compact.iter().any(|c| matches!(c, '[' | ']' | '(' | ')' | '|' | '~' | '-')) {
        return Err(tr("motif hexadécimal : les sauts, alternatives et négations ne sont pas gérés (seuls les octets et les jokers « ?? » le sont)", "hexadecimal pattern: jumps, alternatives and negations are not supported (only bytes and “??” wildcards are)").into());
    }
    if !compact.len().is_multiple_of(2) {
        return Err(tr("motif hexadécimal : les octets s'écrivent par deux chiffres (4D 5A) ou par un joker « ?? »", "hexadecimal pattern: bytes are written with two digits (4D 5A) or with a “??” wildcard").into());
    }
    let mut out = Vec::new();
    for pair in compact.chunks(2) {
        match (pair[0], pair[1]) {
            ('?', '?') => out.push(None),
            (hi, lo) => match (hi.to_digit(16), lo.to_digit(16)) {
                (Some(hi), Some(lo)) => out.push(Some((hi * 16 + lo) as u8)),
                _ => return Err(tr("motif hexadécimal : seuls les octets (4D) et les jokers (??) sont gérés", "hexadecimal pattern: only bytes (4D) and wildcards (??) are supported").into()),
            },
        }
    }
    if out.iter().all(Option::is_none) {
        return Err(tr("motif hexadécimal : il faut au moins un octet précis, pas seulement des jokers", "hexadecimal pattern: at least one exact byte is needed, not only wildcards").into());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------------
// Modèle
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug)]
enum Matcher {
    /// Octets avec jokers ; `fold` : la recherche se fait dans une copie du contenu en minuscules.
    Bytes { pattern: Vec<Option<u8>>, fold: bool },
    Regex(Regex),
}

#[derive(Debug)]
struct Pattern {
    id: String,
    matchers: Vec<Matcher>,
}

#[derive(Debug, Clone)]
enum Need {
    All,
    AtLeast(usize),
}

#[derive(Debug)]
enum Expr {
    Num(u64),
    Bool(bool),
    Filesize,
    Present(usize),
    Count(usize),
    UInt { width: usize, big: bool, offset: u64 },
    Cmp(Box<Expr>, Op, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Of(Need, Vec<usize>),
}

#[derive(Debug)]
struct Rule {
    name: String,
    level: Level,
    description: String,
    advice: String,
    patterns: Vec<Pattern>,
    condition: Expr,
}

/// Ensemble de règles prêtes à être appliquées.
#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
    needs_folded: bool,
}

// ---------------------------------------------------------------------------------------------------------------------
// Analyse syntaxique
// ---------------------------------------------------------------------------------------------------------------------

/// Minuscules sans accents : sert à reconnaître les mots-clés français ou anglais.
fn fold(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .map(|c| match c {
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'à' | 'â' | 'ä' => 'a',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            other => other,
        })
        .collect()
}

fn parse_level(text: &str) -> Option<Level> {
    match fold(text).as_str() {
        "critical" | "critique" => Some(Level::Critical),
        "high" | "haute" | "elevee" | "eleve" => Some(Level::High),
        "medium" | "moyenne" | "moyen" => Some(Level::Medium),
        "low" | "faible" | "basse" => Some(Level::Low),
        "info" | "information" => Some(Level::Info),
        _ => None,
    }
}

struct Parser {
    tokens: Vec<Spanned>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos).map(|(t, _)| t)
    }

    fn peek_at(&self, offset: usize) -> Option<&Tok> {
        self.tokens.get(self.pos + offset).map(|(t, _)| t)
    }

    fn line(&self) -> usize {
        self.tokens.get(self.pos).or_else(|| self.tokens.last()).map_or(1, |(_, l)| *l)
    }

    fn next(&mut self) -> Option<Tok> {
        let token = self.tokens.get(self.pos).map(|(t, _)| t.clone());
        self.pos += 1;
        token
    }

    fn error<T>(&self, message: impl Into<String>) -> Result<T, String> {
        Err(tf!("ligne {} : {}", "line {}: {}", self.line(), message.into()))
    }

    fn eat(&mut self, expected: &Tok) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &Tok, what: &str) -> Result<(), String> {
        if self.eat(expected) {
            Ok(())
        } else {
            self.error(tf!("{what} attendu", "{what} expected"))
        }
    }

    fn eat_word(&mut self, words: &[&str]) -> bool {
        if let Some(Tok::Ident(word)) = self.peek() {
            if words.contains(&fold(word).as_str()) {
                self.pos += 1;
                return true;
            }
        }
        false
    }

    fn at_word(&self, offset: usize, words: &[&str]) -> bool {
        matches!(self.peek_at(offset), Some(Tok::Ident(word)) if words.contains(&fold(word).as_str()))
    }
}

/// Lit un texte de règles. Texte vide ou blanc = aucune règle. Les erreurs citent la ligne en cause.
pub fn parse_rules(text: &str) -> Result<RuleSet, String> {
    if text.len() > MAX_RULES_TEXT {
        return Err(tf!("le texte des règles dépasse {} Ko", "the text of the rules exceeds {} KB", MAX_RULES_TEXT / 1024));
    }
    if text.trim().is_empty() {
        return Ok(RuleSet::default());
    }
    let mut parser = Parser { tokens: lex(text)?, pos: 0 };
    let mut rules: Vec<Rule> = Vec::new();
    while parser.peek().is_some() {
        let rule = parse_rule(&mut parser)?;
        if rules.iter().any(|r| r.name == rule.name) {
            return Err(tf!("la règle « {} » est définie deux fois", "the rule “{}” is defined twice", rule.name));
        }
        if rules.len() >= MAX_RULES {
            return Err(tf!("{MAX_RULES} règles au plus", "{MAX_RULES} rules at most"));
        }
        rules.push(rule);
    }
    let needs_folded = rules.iter().flat_map(|r| &r.patterns).flat_map(|p| &p.matchers).any(|m| matches!(m, Matcher::Bytes { fold: true, .. }));
    Ok(RuleSet { rules, needs_folded })
}

fn parse_rule(p: &mut Parser) -> Result<Rule, String> {
    if !p.eat_word(&["rule", "regle"]) {
        return p.error(tr("une règle commence par le mot « rule » (ou « règle »)", "a rule starts with the word “rule” (or “règle”)"));
    }
    let name = match p.next() {
        Some(Tok::Ident(name)) => name,
        _ => return p.error(tr("nom de règle attendu après « rule »", "rule name expected after “rule”")),
    };
    p.expect(&Tok::LBrace, tr("« { » après le nom de la règle", "“{” after the rule name"))?;
    let mut level = Level::High;
    let mut description = String::new();
    let mut advice = String::new();
    let mut patterns: Vec<Pattern> = Vec::new();
    let mut condition: Option<Expr> = None;
    loop {
        if p.eat(&Tok::RBrace) {
            break;
        }
        let section = match (p.peek().cloned(), p.peek_at(1)) {
            (Some(Tok::Ident(word)), Some(Tok::Colon)) => fold(&word),
            _ => return p.error(tf!("section « meta: », « strings: » ou « condition: » attendue dans la règle « {name} », ou « }} » pour la terminer", "section “meta:”, “strings:” or “condition:” expected in the rule “{name}”, or “}}” to end it")),
        };
        p.pos += 2;
        match section.as_str() {
            "meta" => parse_meta(p, &mut level, &mut description, &mut advice)?,
            "strings" | "chaines" | "chaine" => parse_strings(p, &mut patterns)?,
            "condition" => {
                if condition.is_some() {
                    return p.error(tf!("la règle « {name} » a deux conditions", "the rule “{name}” has two conditions"));
                }
                condition = Some(parse_or(p, &patterns)?);
            }
            other => return p.error(tf!("section « {other}: » inconnue (meta, strings, condition)", "unknown section “{other}:” (meta, strings, condition)")),
        }
    }
    let Some(condition) = condition else {
        return Err(tf!("la règle « {name} » n'a pas de condition", "the rule “{name}” has no condition"));
    };
    Ok(Rule { name, level, description, advice, patterns, condition })
}

fn parse_meta(p: &mut Parser, level: &mut Level, description: &mut String, advice: &mut String) -> Result<(), String> {
    while let (Some(Tok::Ident(key)), Some(Tok::Assign)) = (p.peek().cloned(), p.peek_at(1)) {
        p.pos += 2;
        let value = match p.next() {
            Some(Tok::Str(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
            Some(Tok::Num(n)) => n.to_string(),
            Some(Tok::Ident(word)) => word,
            _ => return p.error(tf!("valeur attendue pour « {key} »", "value expected for “{key}”")),
        };
        match fold(&key).as_str() {
            "severity" | "gravite" => match parse_level(&value) {
                Some(parsed) => *level = parsed,
                None => return p.error(tf!("gravité « {value} » inconnue (critique, élevée, moyenne, faible ou information)", "unknown severity “{value}” (critical, high, medium, low or information)")),
            },
            "description" => *description = value,
            "advice" | "conseil" => *advice = value,
            _ => {} // les autres métadonnées (auteur, date, référence) sont ignorées
        }
    }
    Ok(())
}

fn parse_strings(p: &mut Parser, patterns: &mut Vec<Pattern>) -> Result<(), String> {
    while let (Some(Tok::StrId(id)), Some(Tok::Assign)) = (p.peek().cloned(), p.peek_at(1)) {
        p.pos += 2;
        if id.ends_with('*') {
            return p.error(tr("un nom de chaîne ne peut pas finir par « * » ici", "a string name cannot end with “*” here"));
        }
        if patterns.iter().any(|existing| existing.id == id) {
            return p.error(tf!("la chaîne ${id} est définie deux fois", "the string ${id} is defined twice"));
        }
        let value = p.next();
        let mut modifiers: Vec<String> = Vec::new();
        while let (Some(Tok::Ident(word)), next) = (p.peek(), p.peek_at(1)) {
            if next == Some(&Tok::Colon) {
                break; // c'est le titre de la section suivante (condition:), pas un modificateur
            }
            modifiers.push(fold(word));
            p.pos += 1;
        }
        let has = |m: &str| modifiers.iter().any(|x| x == m);
        if let Some(unknown) = modifiers.iter().find(|m| !matches!(m.as_str(), "nocase" | "wide" | "ascii")) {
            return p.error(tf!("modificateur « {unknown} » non géré (nocase, wide, ascii)", "unsupported modifier “{unknown}” (nocase, wide, ascii)"));
        }
        let matchers = match value {
            Some(Tok::Str(bytes)) => {
                if bytes.is_empty() {
                    return p.error(tf!("la chaîne ${id} est vide", "the string ${id} is empty"));
                }
                let nocase = has("nocase");
                let base: Vec<u8> = if nocase { bytes.to_ascii_lowercase() } else { bytes };
                let ascii = has("ascii") || !has("wide");
                let mut found = Vec::new();
                if ascii {
                    found.push(Matcher::Bytes { pattern: base.iter().map(|b| Some(*b)).collect(), fold: nocase });
                }
                if has("wide") {
                    found.push(Matcher::Bytes { pattern: base.iter().flat_map(|b| [Some(*b), Some(0)]).collect(), fold: nocase });
                }
                found
            }
            Some(Tok::Hex(pattern)) => {
                if !modifiers.is_empty() {
                    return p.error(tr("les modificateurs ne s'appliquent pas à un motif hexadécimal", "modifiers do not apply to a hexadecimal pattern"));
                }
                vec![Matcher::Bytes { pattern, fold: false }]
            }
            Some(Tok::Regex(source, flags)) => {
                if !modifiers.is_empty() {
                    return p.error(tr("pour une expression régulière, utilisez les options /i et /s à la place des modificateurs", "for a regular expression, use the /i and /s options instead of modifiers"));
                }
                let mut builder = RegexBuilder::new(&source);
                builder.unicode(false).size_limit(2 * 1024 * 1024);
                for flag in flags.chars() {
                    match flag {
                        'i' => {
                            builder.case_insensitive(true);
                        }
                        's' => {
                            builder.dot_matches_new_line(true);
                        }
                        other => return p.error(tf!("option /{other} non gérée pour une expression régulière (i, s)", "unsupported option /{other} for a regular expression (i, s)")),
                    }
                }
                match builder.build() {
                    Ok(regex) => vec![Matcher::Regex(regex)],
                    Err(e) => {
                        let reason = e.to_string();
                        let reason = reason.lines().last().unwrap_or(tr("expression invalide", "invalid expression")).trim().to_string();
                        return p.error(tf!("expression régulière de ${id} invalide : {reason}", "invalid regular expression for ${id}: {reason}"));
                    }
                }
            }
            _ => return p.error(tf!("valeur de ${id} attendue : \"texte\", {{ octets }} ou /expression/", "value of ${id} expected: \"text\", {{ bytes }} or /expression/")),
        };
        patterns.push(Pattern { id, matchers });
    }
    Ok(())
}

fn parse_or(p: &mut Parser, patterns: &[Pattern]) -> Result<Expr, String> {
    let mut left = parse_and(p, patterns)?;
    while p.eat_word(&["or", "ou"]) {
        let right = parse_and(p, patterns)?;
        left = Expr::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(p: &mut Parser, patterns: &[Pattern]) -> Result<Expr, String> {
    let mut left = parse_not(p, patterns)?;
    while p.eat_word(&["and", "et"]) {
        let right = parse_not(p, patterns)?;
        left = Expr::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_not(p: &mut Parser, patterns: &[Pattern]) -> Result<Expr, String> {
    if p.eat_word(&["not", "non"]) {
        return Ok(Expr::Not(Box::new(parse_not(p, patterns)?)));
    }
    let left = parse_atom(p, patterns)?;
    if let Some(Tok::Cmp(op)) = p.peek().cloned() {
        p.pos += 1;
        let right = parse_atom(p, patterns)?;
        return Ok(Expr::Cmp(Box::new(left), op, Box::new(right)));
    }
    Ok(left)
}

fn index_of(p: &Parser, patterns: &[Pattern], id: &str) -> Result<usize, String> {
    patterns.iter().position(|pattern| pattern.id == id).ok_or_else(|| tf!("ligne {} : la chaîne ${id} n'est pas définie dans « strings: »", "line {}: the string ${id} is not defined in “strings:”", p.line()))
}

fn parse_atom(p: &mut Parser, patterns: &[Pattern]) -> Result<Expr, String> {
    let of_follows = p.at_word(1, &["of", "parmi"]);
    match p.peek().cloned() {
        Some(Tok::LParen) => {
            p.pos += 1;
            let inner = parse_or(p, patterns)?;
            p.expect(&Tok::RParen, "« ) »")?;
            Ok(inner)
        }
        Some(Tok::StrId(id)) => {
            let index = index_of(p, patterns, &id)?;
            p.pos += 1;
            Ok(Expr::Present(index))
        }
        Some(Tok::CountId(id)) => {
            let index = index_of(p, patterns, &id)?;
            p.pos += 1;
            Ok(Expr::Count(index))
        }
        Some(Tok::Num(n)) if of_follows => {
            p.pos += 2;
            Ok(Expr::Of(Need::AtLeast(n as usize), parse_set(p, patterns)?))
        }
        Some(Tok::Num(n)) => {
            p.pos += 1;
            Ok(Expr::Num(n))
        }
        Some(Tok::Ident(word)) => {
            let word = fold(&word);
            match word.as_str() {
                "any" | "un" if of_follows => {
                    p.pos += 2;
                    Ok(Expr::Of(Need::AtLeast(1), parse_set(p, patterns)?))
                }
                "all" | "tous" if of_follows => {
                    p.pos += 2;
                    Ok(Expr::Of(Need::All, parse_set(p, patterns)?))
                }
                "filesize" | "taille" => {
                    p.pos += 1;
                    Ok(Expr::Filesize)
                }
                "true" => {
                    p.pos += 1;
                    Ok(Expr::Bool(true))
                }
                "false" => {
                    p.pos += 1;
                    Ok(Expr::Bool(false))
                }
                "uint8" | "uint16" | "uint32" | "uint16be" | "uint32be" => {
                    p.pos += 1;
                    p.expect(&Tok::LParen, tr("« ( » après la fonction de lecture", "“(” after the read function"))?;
                    let Some(Tok::Num(offset)) = p.next() else { return p.error(tr("position (nombre) attendue", "position (number) expected")) };
                    p.expect(&Tok::RParen, "« ) »")?;
                    let width = match word.as_str() {
                        "uint8" => 1,
                        "uint16" | "uint16be" => 2,
                        _ => 4,
                    };
                    Ok(Expr::UInt { width, big: word.ends_with("be"), offset })
                }
                _ => p.error(tf!("« {word} » n'est pas compris dans la condition", "“{word}” is not understood in the condition")),
            }
        }
        Some(other) => p.error(tf!("élément inattendu dans la condition : {other:?}", "unexpected element in the condition: {other:?}")),
        None => p.error(tr("la condition est incomplète", "the condition is incomplete")),
    }
}

/// Ensemble de chaînes après « of » : `them` ou `($a, $b, $prefixe*)`.
fn parse_set(p: &mut Parser, patterns: &[Pattern]) -> Result<Vec<usize>, String> {
    if p.eat_word(&["them", "elles", "eux"]) {
        return Ok((0..patterns.len()).collect());
    }
    p.expect(&Tok::LParen, tr("« them » ou « ( » après « of »", "“them” or “(” after “of”"))?;
    let mut set = Vec::new();
    loop {
        let Some(Tok::StrId(id)) = p.next() else { return p.error(tr("nom de chaîne ($nom) attendu", "string name ($name) expected")) };
        if let Some(prefix) = id.strip_suffix('*') {
            let before = set.len();
            set.extend(patterns.iter().enumerate().filter(|(_, pattern)| pattern.id.starts_with(prefix)).map(|(i, _)| i));
            if set.len() == before {
                return p.error(tf!("aucune chaîne ne commence par ${prefix}", "no string starts with ${prefix}"));
            }
        } else {
            set.push(index_of(p, patterns, &id)?);
        }
        if p.eat(&Tok::RParen) {
            break;
        }
        p.expect(&Tok::Comma, tr("« , » ou « ) »", "“,” or “)”"))?;
    }
    Ok(set)
}

// ---------------------------------------------------------------------------------------------------------------------
// Application
// ---------------------------------------------------------------------------------------------------------------------

/// Nombre d'occurrences (sans chevauchement) d'un motif à jokers.
fn count_pattern(hay: &[u8], pattern: &[Option<u8>]) -> usize {
    let Some(anchor_at) = pattern.iter().position(Option::is_some) else { return 0 };
    let anchor = pattern[anchor_at].unwrap_or(0);
    if hay.len() < pattern.len() {
        return 0;
    }
    let last_start = hay.len() - pattern.len();
    let mut count = 0;
    let mut start = 0;
    while start <= last_start {
        let Some(offset) = hay[start + anchor_at..=last_start + anchor_at].iter().position(|b| *b == anchor) else { break };
        let at = start + offset;
        if hay[at..at + pattern.len()].iter().zip(pattern).all(|(b, p)| p.is_none_or(|p| *b == p)) {
            count += 1;
            if count >= COUNT_CAP {
                return count;
            }
            start = at + pattern.len();
        } else {
            start = at + 1;
        }
    }
    count
}

struct Scan<'a> {
    data: &'a [u8],
    size: u64,
    counts: Vec<usize>,
}

impl Scan<'_> {
    fn eval(&self, expr: &Expr) -> i128 {
        let truth = |b: bool| i128::from(b);
        match expr {
            Expr::Num(n) => i128::from(*n),
            Expr::Bool(b) => truth(*b),
            Expr::Filesize => i128::from(self.size),
            Expr::Present(i) => truth(self.counts[*i] > 0),
            Expr::Count(i) => self.counts[*i] as i128,
            Expr::UInt { width, big, offset } => {
                let start = usize::try_from(*offset).unwrap_or(usize::MAX);
                match start.checked_add(*width).and_then(|end| self.data.get(start..end)) {
                    None => -1, // hors du contenu lu : aucune comparaison avec une valeur n'est vraie
                    Some(bytes) => {
                        let mut value = 0u32;
                        let ordered: Vec<u8> = if *big { bytes.to_vec() } else { bytes.iter().rev().copied().collect() };
                        for b in ordered {
                            value = (value << 8) | u32::from(b);
                        }
                        i128::from(value)
                    }
                }
            }
            Expr::Cmp(left, op, right) => {
                let (l, r) = (self.eval(left), self.eval(right));
                truth(match op {
                    Op::Eq => l == r,
                    Op::Ne => l != r,
                    Op::Lt => l < r,
                    Op::Le => l <= r,
                    Op::Gt => l > r,
                    Op::Ge => l >= r,
                })
            }
            Expr::And(l, r) => truth(self.eval(l) != 0 && self.eval(r) != 0),
            Expr::Or(l, r) => truth(self.eval(l) != 0 || self.eval(r) != 0),
            Expr::Not(inner) => truth(self.eval(inner) == 0),
            Expr::Of(need, set) => {
                let matched = set.iter().filter(|i| self.counts[**i] > 0).count();
                truth(match need {
                    Need::All => matched == set.len(),
                    Need::AtLeast(n) => matched >= *n,
                })
            }
        }
    }
}

impl RuleSet {
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Applique toutes les règles au contenu lu (`size` = taille réelle du fichier, qui peut dépasser `data`).
    /// Renvoie un constat par règle déclenchée.
    pub fn evaluate(&self, data: &[u8], size: u64) -> Vec<Finding> {
        let folded = self.needs_folded.then(|| data.to_ascii_lowercase());
        let mut findings = Vec::new();
        for rule in &self.rules {
            let counts: Vec<usize> = rule
                .patterns
                .iter()
                .map(|pattern| {
                    pattern
                        .matchers
                        .iter()
                        .map(|matcher| match matcher {
                            Matcher::Bytes { pattern, fold } => count_pattern(if *fold { folded.as_deref().unwrap_or(data) } else { data }, pattern),
                            Matcher::Regex(regex) => regex.find_iter(data).take(COUNT_CAP).count(),
                        })
                        .sum()
                })
                .collect();
            let scan = Scan { data, size, counts };
            if scan.eval(&rule.condition) == 0 {
                continue;
            }
            let hits: Vec<String> = rule.patterns.iter().zip(&scan.counts).filter(|(_, n)| **n > 0).map(|(p, n)| tf!("${} ({} fois)", "${} (×{})", p.id, n)).collect();
            let mut detail = if rule.description.is_empty() { tr("Ce fichier vérifie la condition de votre règle.", "This file satisfies the condition of your rule.").to_string() } else { rule.description.clone() };
            if !hits.is_empty() {
                detail.push_str(&tf!(" Correspondances : {}.", " Matches: {}.", hits.join(", ")));
            }
            let advice = if rule.advice.is_empty() { tr("Contrôlez ce fichier selon la consigne associée à votre règle.", "Check this file according to the instruction attached to your rule.") } else { &rule.advice };
            findings.push(Finding::new(rule.level, &tf!("Règle personnalisée « {} »", "Custom rule “{}”", rule.name), detail, advice));
        }
        findings
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Empreintes connues
// ---------------------------------------------------------------------------------------------------------------------

/// Empreintes (SHA-256, SHA-1 ou MD5) à signaler, avec un nom facultatif.
#[derive(Debug, Default)]
pub struct KnownHashes {
    entries: Vec<(String, String)>,
}

pub const MAX_KNOWN_HASHES: usize = 10_000;

/// Une empreinte par ligne, suivie d'un nom facultatif (`empreinte  nom`, ou le format de `sha256sum` : `empreinte *fichier`).
/// Les lignes vides et celles qui commencent par `#` sont ignorées.
pub fn parse_known_hashes(text: &str) -> Result<KnownHashes, String> {
    let mut entries = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let hash = parts.next().unwrap_or("").to_ascii_lowercase();
        let label = parts.next().unwrap_or("").trim().trim_start_matches('*').trim().to_string();
        if !matches!(hash.len(), 32 | 40 | 64) || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(tf!("empreintes connues, ligne {} : « {} » n'est ni un SHA-256 (64 caractères), ni un SHA-1 (40), ni un MD5 (32)", "known fingerprints, line {}: “{}” is neither a SHA-256 (64 characters), a SHA-1 (40) nor an MD5 (32)", number + 1, super::model::snippet(&hash)));
        }
        if entries.len() >= MAX_KNOWN_HASHES {
            return Err(tf!("empreintes connues : {MAX_KNOWN_HASHES} au plus", "known fingerprints: {MAX_KNOWN_HASHES} at most"));
        }
        entries.push((hash, label));
    }
    Ok(KnownHashes { entries })
}

impl KnownHashes {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Constat critique si l'une des empreintes du fichier figure dans la liste.
    pub fn check(&self, hashes: &Hashes) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (kind, value) in [("SHA-256", &hashes.sha256), ("SHA-1", &hashes.sha1), ("MD5", &hashes.md5)] {
            if let Some((_, label)) = self.entries.iter().find(|(known, _)| known == value) {
                let name = if label.is_empty() { String::new() } else { tf!(" ({label})", " ({label})") };
                findings.push(Finding::new(
                    Level::Critical,
                    &tf!("Empreinte connue{name}", "Known fingerprint{name}"),
                    tf!("L'empreinte {kind} de ce fichier figure dans votre liste d'empreintes à signaler : c'est exactement le fichier que vous avez demandé de repérer.", "The {kind} fingerprint of this file is in your list of fingerprints to flag: it is exactly the file you asked to spot."),
                    tr("Ne l'ouvrez pas ; supprimez-le ou isolez-le.", "Do not open it; delete it or isolate it."),
                ));
                break;
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn titles(findings: &[Finding]) -> Vec<String> {
        findings.iter().map(|f| f.title.clone()).collect()
    }

    fn fires(rules: &str, data: &[u8]) -> bool {
        !parse_rules(rules).unwrap().evaluate(data, data.len() as u64).is_empty()
    }

    #[test]
    fn a_complete_yara_rule_is_read_and_applied() {
        let rules = r#"
            // Un outil d'administration
            rule Mon_Outil_Interne {
              meta:
                severity = "medium"
                description = "Outil à ne pas laisser traîner"
                author = "moi"
              strings:
                $a = "PsExec" nocase
                $b = { 4D 5A ?? 00 }
                $c = /https?:\/\/[a-z0-9.]+\.onion/i
              condition:
                $a and ($b or $c) and filesize < 5MB
            }
        "#;
        let set = parse_rules(rules).unwrap();
        assert_eq!(set.len(), 1);
        let mut data = b"MZ\x90\x00 ... lancement de psexec sur le poste".to_vec();
        let findings = set.evaluate(&data, data.len() as u64);
        assert_eq!(titles(&findings), ["Règle personnalisée « Mon_Outil_Interne »"]);
        assert_eq!(findings[0].level, Level::Medium);
        assert!(findings[0].detail.contains("Outil à ne pas laisser traîner"));
        assert!(findings[0].detail.contains("$a (1 fois)") && findings[0].detail.contains("$b (1 fois)"), "{}", findings[0].detail);
        assert!(!findings[0].detail.contains("$c"));
        // Sans l'en-tête MZ ni lien .onion, la condition n'est pas remplie.
        data[0] = b'X';
        assert!(set.evaluate(&data, data.len() as u64).is_empty());
        // Trop gros : la condition de taille échoue même si les chaînes sont là.
        let data = b"MZ\x90\x00 psexec";
        assert!(set.evaluate(data, 6 * 1024 * 1024).is_empty());
    }

    #[test]
    fn french_keywords_and_severities_are_accepted() {
        let rules = "règle Exemple {\n meta:\n gravité = \"critique\"\n conseil = \"Supprimez-le\"\n chaînes:\n $x = \"secret\"\n condition:\n $x et non $y2\n}";
        // $y2 n'est pas défini : la règle est refusée avec son nom.
        let error = parse_rules(rules).unwrap_err();
        assert!(error.contains("$y2") && error.contains("ligne"), "{error}");
        let rules = rules.replace(" et non $y2", "");
        let set = parse_rules(&rules).unwrap();
        let findings = set.evaluate("un secret bien gardé".as_bytes(), 21);
        assert_eq!(findings[0].level, Level::Critical);
        assert_eq!(findings[0].advice, "Supprimez-le");
    }

    #[test]
    fn text_strings_support_case_wide_and_escapes() {
        assert!(fires(r#"rule a { strings: $s = "Hello" condition: $s }"#, b"say Hello!"));
        assert!(!fires(r#"rule a { strings: $s = "Hello" condition: $s }"#, b"say hello!"));
        assert!(fires(r#"rule a { strings: $s = "Hello" nocase condition: $s }"#, b"say hELLo!"));
        // wide : UTF-16 LE (un octet nul entre les lettres) ; sans « ascii », le texte simple ne correspond plus.
        let wide = b"H\0e\0l\0l\0o\0";
        assert!(fires(r#"rule a { strings: $s = "Hello" wide condition: $s }"#, wide));
        assert!(!fires(r#"rule a { strings: $s = "Hello" wide condition: $s }"#, b"Hello"));
        assert!(fires(r#"rule a { strings: $s = "Hello" wide ascii condition: $s }"#, b"Hello"));
        assert!(fires(r#"rule a { strings: $s = "Hello" wide nocase condition: $s }"#, b"h\0E\0l\0L\0o\0"));
        // séquences d'échappement
        assert!(fires(r#"rule a { strings: $s = "a\x00b\"c\\d\n" condition: $s }"#, b"xa\x00b\"c\\d\ny"));
        // accents : les octets UTF-8 sont comparés tels quels
        assert!(fires("rule a { strings: $s = \"café\" condition: $s }", "un café noir".as_bytes()));
    }

    #[test]
    fn hex_patterns_support_wildcards() {
        let rule = "rule h { strings: $m = { 4D 5A ?? 00 03 } condition: $m }";
        assert!(fires(rule, b"..MZ\xAA\x00\x03.."));
        assert!(fires(rule, b"MZ\x00\x00\x03"));
        assert!(!fires(rule, b"MZ\xAA\x01\x03"));
        // un joker en tête du motif
        assert!(fires("rule h { strings: $m = { ?? 5A 90 } condition: $m }", b"..MZ\x90.."));
        assert!(!fires("rule h { strings: $m = { ?? 5A 90 } condition: $m }", b"\x5A\x90"));
        // fin du contenu : pas de lecture hors limites
        assert!(!fires("rule h { strings: $m = { 41 42 43 } condition: $m }", b"AB"));
    }

    #[test]
    fn regular_expressions_work_on_bytes_with_options() {
        let rule = r#"rule r { strings: $p = /powershell\s+-enc\w*/i condition: $p }"#;
        assert!(fires(rule, b"cmd /c PowerShell   -EncodedCommand AAAA"));
        assert!(!fires(rule, b"powershell -File a.ps1"));
        assert!(fires(r#"rule r { strings: $p = /a.b/s condition: $p }"#, b"a\nb"));
        assert!(!fires(r#"rule r { strings: $p = /a.b/ condition: $p }"#, b"a\nb"));
        // le « / » échappé fait partie de l'expression
        assert!(fires(r#"rule r { strings: $p = /http:\/\/x\.fr/ condition: $p }"#, b"voir http://x.fr/page"));
        // octets non UTF-8 acceptés dans le contenu
        assert!(fires(r#"rule r { strings: $p = /\xFF\xFE/ condition: $p }"#, b"\x00\xFF\xFE\x00"));
    }

    #[test]
    fn conditions_combine_strings_counts_sizes_and_headers() {
        let strings = r#"strings: $a1 = "alpha" $a2 = "alpine" $b = "beta""#;
        let rule = |condition: &str| format!("rule c {{ {strings} condition: {condition} }}");
        let data = b"alpha alpha alpha beta";
        assert!(fires(&rule("any of them"), data));
        assert!(fires(&rule("2 of them"), data));
        assert!(!fires(&rule("all of them"), data)); // $a2 absent
        assert!(fires(&rule("all of ($a1, $b)"), data));
        assert!(fires(&rule("any of ($a*)"), data));
        assert!(!fires(&rule("2 of ($a*)"), data));
        assert!(fires(&rule("#a1 == 3"), data));
        assert!(fires(&rule("#a1 >= 3 and #b < 2"), data));
        assert!(!fires(&rule("#a1 > 3"), data));
        assert!(fires(&rule("not $a2"), data));
        assert!(fires(&rule("$a2 or $b"), data));
        assert!(fires(&rule("($a2 or $b) and not ($a2 and $b)"), data));
        assert!(fires(&rule("filesize == 22"), data));
        assert!(fires(&rule("filesize < 1KB and $b"), data));
        assert!(!fires(&rule("filesize > 1KB"), data));
        // précédence : « and » avant « or »
        assert!(fires(&rule("$a2 and $a2 or $b"), data));
        assert!(!fires(&rule("$a2 and ($a2 or $b)"), data));
        // en-têtes
        let mz = b"MZ\x90\x00\x03\x00\x00\x00";
        assert!(fires("rule m { condition: uint16(0) == 0x5A4D }", mz));
        assert!(fires("rule m { condition: uint32(4) == 3 }", mz));
        assert!(fires("rule m { condition: uint16be(0) == 0x4D5A }", mz));
        assert!(fires("rule m { condition: uint8(0) == 77 }", mz));
        assert!(!fires("rule m { condition: uint16(0) == 0x5A4D }", b"PK\x03\x04"));
        assert!(!fires("rule m { condition: uint32(100) == 0 }", mz)); // hors du contenu
        assert!(fires("rule t { condition: true }", b""));
        assert!(!fires("rule t { condition: false }", b""));
    }

    #[test]
    fn several_rules_report_each_one_that_fires() {
        let rules = "rule un { strings: $a = \"un\" condition: $a }\nrule deux { meta: severity = \"low\" strings: $a = \"deux\" condition: $a }\nrule trois { strings: $a = \"trois\" condition: $a }";
        let set = parse_rules(rules).unwrap();
        let findings = set.evaluate(b"un et trois", 11);
        assert_eq!(titles(&findings), ["Règle personnalisée « un »", "Règle personnalisée « trois »"]);
        assert_eq!(findings[0].level, Level::High); // gravité par défaut
        assert!(parse_rules("").unwrap().is_empty());
        assert!(parse_rules("  \n // rien\n").unwrap().is_empty());
    }

    #[test]
    fn mistakes_are_explained_with_their_line() {
        let cases = [
            ("rule { condition: true }", "nom de règle"),
            ("rule a condition: true", "« { »"),
            ("rule a { strings: $x = \"\" condition: $x }", "vide"),
            ("rule a { strings: $x = \"a\" fullword condition: $x }", "fullword"),
            ("rule a { strings: $x = { 4D 5 } condition: $x }", "par deux"),
            ("rule a { strings: $x = { ?? ?? } condition: $x }", "au moins un octet"),
            ("rule a { strings: $x = { 41 [2] 42 } condition: $x }", "sauts"),
            ("rule a { strings: $x = /(/ condition: $x }", "invalide"),
            ("rule a { strings: $x = /a/m condition: $x }", "option /m"),
            ("rule a { strings: $x = \"a\" $x = \"b\" condition: $x }", "deux fois"),
            ("rule a { strings: $x = \"a\" condition: $y }", "$y"),
            ("rule a { strings: $x = \"a\" }", "pas de condition"),
            ("rule a { condition: true condition: false }", "deux conditions"),
            ("rule a { condition: true and }", "inattendu"),
            ("rule a { condition: true and", "incomplète"),
            ("rule a { condition: 2 of ($zz*) }", "aucune chaîne"),
            ("rule a { condition: bidule }", "bidule"),
            ("rule a { meta: severity = \"énorme\" condition: true }", "gravité"),
            ("rule a { strings: $x = \"abc condition: true }", "jamais refermée"),
            ("rule a { strings: $x = \"a\\qb\" condition: true }", "séquence"),
            ("rule a { condition: true } rule a { condition: true }", "deux fois"),
            ("rule a { condition: true } @", "inattendu"),
            ("rule a { /* jamais fermé condition: true }", "commentaire"),
            ("rule a { condition: uint16(x) == 1 }", "position"),
            ("rule a { wat: true }", "inconnue"),
            ("quelque chose", "rule"),
        ];
        for (text, expected) in cases {
            let error = parse_rules(text).expect_err(text);
            assert!(error.contains(expected), "« {text} » → {error}");
        }
        let error = parse_rules("rule a {\n  strings:\n    $x = \"a\"\n  condition:\n    $y\n}").unwrap_err();
        assert!(error.starts_with("ligne 5"), "{error}");
        assert!(parse_rules(&"x".repeat(MAX_RULES_TEXT + 1)).unwrap_err().contains("64 Ko"));
        let many: String = (0..=MAX_RULES).map(|i| format!("rule r{i} {{ condition: true }}\n")).collect();
        assert!(parse_rules(&many).unwrap_err().contains("50 règles"));
    }

    #[test]
    fn a_pattern_made_only_of_wildcards_or_a_huge_count_does_not_hang() {
        // 20 000 occurrences : le comptage s'arrête au plafond.
        let data = vec![b'a'; 20_000];
        let set = parse_rules("rule r { strings: $a = \"a\" condition: #a == 10000 }").unwrap();
        assert_eq!(set.evaluate(&data, 20_000).len(), 1);
        // pas de chevauchement : « aa » dans « aaa » = 1
        assert!(fires("rule r { strings: $a = \"aa\" condition: #a == 1 }", b"aaa"));
        assert!(fires("rule r { strings: $a = \"ab\" condition: #a == 2 }", b"abab"));
    }

    #[test]
    fn known_hashes_are_read_in_several_formats_and_matched() {
        let sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let md5 = "900150983cd24fb0d6963f7d28e17f72";
        let text = format!("# bulletin\n\n{}  Rançongiciel X\n{md5} *installer.exe\n", sha256.to_uppercase());
        let known = parse_known_hashes(&text).unwrap();
        assert_eq!(known.len(), 2);
        let hashes = Hashes { sha256: sha256.into(), sha1: "a".repeat(40), md5: md5.into() };
        let findings = known.check(&hashes);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].level, Level::Critical);
        assert!(findings[0].title.contains("Rançongiciel X") && findings[0].detail.contains("SHA-256"), "{:?}", findings[0]);
        // seul le MD5 correspond
        let hashes = Hashes { sha256: "0".repeat(64), sha1: "1".repeat(40), md5: md5.into() };
        let findings = known.check(&hashes);
        assert!(findings[0].title.contains("Empreinte connue") && findings[0].detail.contains("MD5"), "{:?}", findings[0]);
        // aucune correspondance
        let hashes = Hashes { sha256: "2".repeat(64), sha1: "3".repeat(40), md5: "4".repeat(32) };
        assert!(known.check(&hashes).is_empty());
        assert!(parse_known_hashes("").unwrap().is_empty());
    }

    #[test]
    fn a_bad_known_hash_names_its_line() {
        let error = parse_known_hashes(&format!("{}\nabc123 nom\n", "a".repeat(64))).unwrap_err();
        assert!(error.contains("ligne 2") && error.contains("abc123"), "{error}");
        assert!(parse_known_hashes(&format!("{} x", "g".repeat(64))).is_err());
        assert!(parse_known_hashes(&"a".repeat(63)).is_err());
    }


    #[test]
    fn the_english_rule_errors_and_findings_are_in_english() {
        use multitool_core::{with_lang, Lang};
        with_lang(Lang::En, || {
            let cases = [
                ("rule { condition: true }", "rule name expected"),
                ("rule a condition: true", "after the rule name expected"),
                ("rule a { strings: $x = \"\" condition: $x }", "is empty"),
                ("rule a { strings: $x = { 4D 5 } condition: $x }", "two digits"),
                ("rule a { strings: $x = /(/ condition: $x }", "invalid regular expression"),
                ("rule a { strings: $x = \"a\" condition: $y }", "is not defined"),
                ("rule a { strings: $x = \"a\" }", "has no condition"),
                ("rule a { condition: bidule }", "is not understood"),
                ("rule a { meta: severity = \"enormous\" condition: true }", "unknown severity"),
                ("rule a { strings: $x = \"abc condition: true }", "never closed"),
                ("rule a { condition: true } rule a { condition: true }", "defined twice"),
            ];
            for (text, expected) in cases {
                let error = parse_rules(text).err().unwrap_or_default();
                assert!(error.contains(expected), "{text} : {error}");
            }
            let rules = parse_rules("rule demo { meta: severity = \"high\" description = \"x\" strings: $a = \"hello\" condition: $a }").unwrap();
            let found = rules.evaluate(b"say hello", 9);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].level, Level::High);
            assert!(found[0].title.starts_with("Custom rule") && found[0].detail.contains("Matches: $a (×1)"), "{} / {}", found[0].title, found[0].detail);
            let error = parse_known_hashes("zzz\n").err().unwrap_or_default();
            assert!(error.contains("known fingerprints, line 1") && error.contains("neither a SHA-256"), "{error}");
        });
    }
}
