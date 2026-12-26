//! Zero-panic pattern matching and binary detection for `ord file search`.
//!
//! Supports fixed-string search (`-F`) and a linear-time Thompson NFA regex
//! engine with no backtracking (immune to ReDoS), compiled with strict
//! state-count bounds.

use crate::error::CliError;

/// Maximum number of NFA states allowed for a compiled regex pattern.
const MAX_NFA_STATES: usize = 16_384;
/// Maximum repetition count allowed in `{m,n}` quantifiers.
const MAX_REPEAT: usize = 1_000;
/// Number of leading bytes inspected for NUL bytes when classifying binary files.
pub const BINARY_SNIFF_LEN: usize = 8_192;

/// Returns `true` if `bytes` looks like binary data (contains a NUL byte in the
/// leading [`BINARY_SNIFF_LEN`] bytes, matching Git's buffer heuristic).
pub fn is_binary_content(bytes: &[u8]) -> bool {
    let prefix = bytes
        .get(..bytes.len().min(BINARY_SNIFF_LEN))
        .unwrap_or(bytes);
    prefix.contains(&0)
}

/// A compiled search pattern for `ord file search`.
#[derive(Debug)]
pub enum PatternMatcher {
    /// Fixed substring search.
    Fixed {
        /// Literal byte needle to match.
        needle: Vec<u8>,
        /// Whether ASCII case is ignored during matching.
        ignore_case: bool,
    },
    /// Compiled Thompson NFA regex.
    Regex(Nfa),
}

impl PatternMatcher {
    /// Compiles `pattern` according to `fixed_strings` and `ignore_case`.
    pub fn compile(
        pattern: &str,
        fixed_strings: bool,
        ignore_case: bool,
    ) -> Result<Self, CliError> {
        if fixed_strings {
            let needle = if ignore_case {
                pattern.to_lowercase().into_bytes()
            } else {
                pattern.as_bytes().to_vec()
            };
            return Ok(Self::Fixed {
                needle,
                ignore_case,
            });
        }
        let nfa = Nfa::compile(pattern, ignore_case)?;
        Ok(Self::Regex(nfa))
    }

    /// Returns `true` if `line` (without its trailing newline) matches.
    pub fn is_match(&self, line: &[u8]) -> bool {
        match self {
            Self::Fixed {
                needle,
                ignore_case,
            } => {
                if needle.is_empty() {
                    return true;
                }
                if *ignore_case {
                    let folded = String::from_utf8_lossy(line).to_lowercase();
                    contains_subslice(folded.as_bytes(), needle)
                } else {
                    contains_subslice(line, needle)
                }
            }
            Self::Regex(nfa) => nfa.is_match(line),
        }
    }

    /// Counts non-overlapping occurrences of a fixed-string pattern in
    /// `haystack`. Returns `0` for empty needles or regex patterns.
    pub fn count_literal_occurrences(&self, haystack: &[u8]) -> usize {
        match self {
            Self::Fixed {
                needle,
                ignore_case,
            } => {
                if needle.is_empty() {
                    return 0;
                }
                if *ignore_case {
                    let folded = String::from_utf8_lossy(haystack).to_lowercase();
                    count_non_overlapping(folded.as_bytes(), needle)
                } else {
                    count_non_overlapping(haystack, needle)
                }
            }
            Self::Regex(_) => 0,
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn count_non_overlapping(haystack: &[u8], needle: &[u8]) -> usize {
    let nlen = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(remaining) = haystack.get(pos..) {
        if remaining.len() < nlen {
            break;
        }
        let Some(offset) = remaining.windows(nlen).position(|w| w == needle) else {
            break;
        };
        count = count.saturating_add(1);
        pos = pos.saturating_add(offset).saturating_add(nlen);
    }
    count
}

/// One NFA instruction.
#[derive(Debug, Clone)]
enum Inst {
    /// Match a single character predicate and advance to `next`.
    Char { pred: CharPred, next: usize },
    /// Zero-width assertion: start of line (`^`, `\A`).
    StartOfLine { next: usize },
    /// Zero-width assertion: end of line (`$`, `\z`, `\Z`).
    EndOfLine { next: usize },
    /// Zero-width assertion: ASCII word boundary (`\b`).
    WordBoundary { next: usize },
    /// Zero-width assertion: non-word boundary (`\B`).
    NotWordBoundary { next: usize },
    /// Epsilon split to `a` and `b`.
    Split { a: usize, b: usize },
    /// Accepting match state.
    Match,
}

#[derive(Debug, Clone)]
enum CharPred {
    Any,
    Literal {
        ch: char,
        ignore_case: bool,
    },
    Class {
        negated: bool,
        items: Vec<ClassItem>,
        ignore_case: bool,
    },
}

#[derive(Debug, Clone)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
}

impl CharPred {
    fn matches(&self, c: char) -> bool {
        match self {
            Self::Any => c != '\n',
            Self::Literal { ch, ignore_case } => char_eq(c, *ch, *ignore_case),
            Self::Class {
                negated,
                items,
                ignore_case,
            } => {
                let hit = items.iter().any(|item| item.matches(c, *ignore_case));
                if *negated {
                    !hit
                } else {
                    hit
                }
            }
        }
    }
}

impl ClassItem {
    fn matches(&self, c: char, ignore_case: bool) -> bool {
        match self {
            Self::Single(target) => char_eq(c, *target, ignore_case),
            Self::Range(lo, hi) => {
                if ignore_case {
                    let c_lo = fold_char(c);
                    let r_lo = fold_char(*lo);
                    let r_hi = fold_char(*hi);
                    c_lo >= r_lo && c_lo <= r_hi
                } else {
                    c >= *lo && c <= *hi
                }
            }
            Self::Digit => c.is_ascii_digit(),
            Self::NotDigit => !c.is_ascii_digit(),
            Self::Word => is_word_char(c),
            Self::NotWord => !is_word_char(c),
            Self::Space => c.is_ascii_whitespace(),
            Self::NotSpace => !c.is_ascii_whitespace(),
        }
    }
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn fold_char(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

fn char_eq(a: char, b: char, ignore_case: bool) -> bool {
    if ignore_case {
        fold_char(a) == fold_char(b)
    } else {
        a == b
    }
}

/// AST for parsed regex expressions.
#[derive(Debug, Clone)]
enum Expr {
    Empty,
    Pred(CharPred),
    StartOfLine,
    EndOfLine,
    WordBoundary,
    NotWordBoundary,
    Concat(Vec<Expr>),
    Alt(Vec<Expr>),
    Repeat {
        inner: Box<Expr>,
        min: usize,
        max: Option<usize>,
    },
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    ignore_case: bool,
}

impl Parser {
    fn new(pattern: &str, ignore_case: bool) -> Self {
        Self {
            chars: pattern.chars().collect(),
            pos: 0,
            ignore_case,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos = self.pos.saturating_add(1);
        Some(ch)
    }

    fn parse_all(mut self) -> Result<Expr, CliError> {
        let expr = self.parse_alt()?;
        if self.peek().is_some() {
            return Err(CliError::InvalidPattern(
                "unmatched closing parenthesis ')'".to_owned(),
            ));
        }
        Ok(expr)
    }

    fn parse_alt(&mut self) -> Result<Expr, CliError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.next();
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(Expr::Empty))
        } else {
            Ok(Expr::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Expr, CliError> {
        let mut parts = Vec::new();
        while let Some(c) = self.peek() {
            if c == ')' || c == '|' {
                break;
            }
            let atom = self.parse_atom()?;
            let quantified = self.parse_quantifier(atom)?;
            parts.push(quantified);
        }
        match parts.len() {
            0 => Ok(Expr::Empty),
            1 => Ok(parts.pop().unwrap_or(Expr::Empty)),
            _ => Ok(Expr::Concat(parts)),
        }
    }

    fn parse_atom(&mut self) -> Result<Expr, CliError> {
        let Some(c) = self.next() else {
            return Ok(Expr::Empty);
        };
        match c {
            '.' => Ok(Expr::Pred(CharPred::Any)),
            '^' => Ok(Expr::StartOfLine),
            '$' => Ok(Expr::EndOfLine),
            '(' => {
                // Support non-capturing `(?:...)` and plain `(...)`.
                if self.peek() == Some('?') {
                    self.next();
                    if self.peek() == Some(':') {
                        self.next();
                    } else {
                        return Err(CliError::InvalidPattern(
                            "unsupported group modifier '(?'".to_owned(),
                        ));
                    }
                }
                let inner = self.parse_alt()?;
                if self.next() != Some(')') {
                    return Err(CliError::InvalidPattern(
                        "unclosed parenthesis '('".to_owned(),
                    ));
                }
                Ok(inner)
            }
            '[' => self.parse_class(),
            '\\' => self.parse_escape(),
            '*' | '+' | '?' => Err(CliError::InvalidPattern(format!(
                "nothing to repeat before '{c}'"
            ))),
            literal => Ok(Expr::Pred(CharPred::Literal {
                ch: literal,
                ignore_case: self.ignore_case,
            })),
        }
    }

    fn parse_escape(&mut self) -> Result<Expr, CliError> {
        let Some(c) = self.next() else {
            return Err(CliError::InvalidPattern(
                "trailing backslash in pattern".to_owned(),
            ));
        };
        match c {
            'b' => return Ok(Expr::WordBoundary),
            'B' => return Ok(Expr::NotWordBoundary),
            'A' => return Ok(Expr::StartOfLine),
            'z' | 'Z' => return Ok(Expr::EndOfLine),
            _ => {}
        }
        let item = match c {
            'd' => Some(ClassItem::Digit),
            'D' => Some(ClassItem::NotDigit),
            'w' => Some(ClassItem::Word),
            'W' => Some(ClassItem::NotWord),
            's' => Some(ClassItem::Space),
            'S' => Some(ClassItem::NotSpace),
            _ => None,
        };
        if let Some(class_item) = item {
            return Ok(Expr::Pred(CharPred::Class {
                negated: false,
                items: vec![class_item],
                ignore_case: self.ignore_case,
            }));
        }
        let ch = match c {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            other if other.is_ascii_alphanumeric() => {
                return Err(CliError::InvalidPattern(format!(
                    "unsupported escape sequence '\\{other}'"
                )));
            }
            other => other,
        };
        Ok(Expr::Pred(CharPred::Literal {
            ch,
            ignore_case: self.ignore_case,
        }))
    }

    fn parse_class(&mut self) -> Result<Expr, CliError> {
        let negated = if self.peek() == Some('^') {
            self.next();
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let Some(c) = self.next() else {
                return Err(CliError::InvalidPattern(
                    "unclosed character class '['".to_owned(),
                ));
            };
            if c == ']' && !first {
                break;
            }
            first = false;
            let item = if c == '\\' {
                self.parse_class_escape()?
            } else {
                ClassItem::Single(c)
            };
            if let ClassItem::Single(start) = item
                && self.peek() == Some('-')
                && self.chars.get(self.pos.saturating_add(1)) != Some(&']')
            {
                self.next(); // consume '-'
                let Some(end_raw) = self.next() else {
                    return Err(CliError::InvalidPattern(
                        "unclosed character class '['".to_owned(),
                    ));
                };
                let end = if end_raw == '\\' {
                    match self.parse_class_escape()? {
                        ClassItem::Single(ec) => ec,
                        _ => {
                            return Err(CliError::InvalidPattern(
                                "invalid character range in class".to_owned(),
                            ));
                        }
                    }
                } else {
                    end_raw
                };
                if start > end {
                    return Err(CliError::InvalidPattern(format!(
                        "invalid character range '{start}-{end}'"
                    )));
                }
                items.push(ClassItem::Range(start, end));
                continue;
            }
            items.push(item);
        }
        Ok(Expr::Pred(CharPred::Class {
            negated,
            items,
            ignore_case: self.ignore_case,
        }))
    }

    fn parse_class_escape(&mut self) -> Result<ClassItem, CliError> {
        let Some(c) = self.next() else {
            return Err(CliError::InvalidPattern(
                "trailing backslash in character class".to_owned(),
            ));
        };
        Ok(match c {
            'd' => ClassItem::Digit,
            'D' => ClassItem::NotDigit,
            'w' => ClassItem::Word,
            'W' => ClassItem::NotWord,
            's' => ClassItem::Space,
            'S' => ClassItem::NotSpace,
            'n' => ClassItem::Single('\n'),
            'r' => ClassItem::Single('\r'),
            't' => ClassItem::Single('\t'),
            other if other.is_ascii_alphanumeric() => {
                return Err(CliError::InvalidPattern(format!(
                    "unsupported escape sequence '\\{other}' in character class"
                )));
            }
            other => ClassItem::Single(other),
        })
    }

    fn parse_quantifier(&mut self, atom: Expr) -> Result<Expr, CliError> {
        let quant = match self.peek() {
            Some('*') => {
                self.next();
                Some((0, None))
            }
            Some('+') => {
                self.next();
                Some((1, None))
            }
            Some('?') => {
                self.next();
                Some((0, Some(1)))
            }
            Some('{') => self.try_parse_brace_quantifier()?,
            _ => None,
        };
        let Some((min, max)) = quant else {
            return Ok(atom);
        };
        // Non-greedy suffix `?` does not change boolean line match existence.
        if self.peek() == Some('?') {
            self.next();
        }
        Ok(Expr::Repeat {
            inner: Box::new(atom),
            min,
            max,
        })
    }

    fn try_parse_brace_quantifier(&mut self) -> Result<Option<(usize, Option<usize>)>, CliError> {
        let saved = self.pos;
        self.next(); // consume '{'
        let Some(min) = self.parse_uint() else {
            self.pos = saved;
            return Ok(None);
        };
        if min > MAX_REPEAT {
            return Err(CliError::InvalidPattern(format!(
                "repetition count exceeds maximum ({MAX_REPEAT})"
            )));
        }
        match self.peek() {
            Some('}') => {
                self.next();
                Ok(Some((min, Some(min))))
            }
            Some(',') => {
                self.next();
                if self.peek() == Some('}') {
                    self.next();
                    Ok(Some((min, None)))
                } else if let Some(max) = self.parse_uint() {
                    if self.peek() != Some('}') {
                        self.pos = saved;
                        return Ok(None);
                    }
                    self.next();
                    if max > MAX_REPEAT {
                        return Err(CliError::InvalidPattern(format!(
                            "repetition count exceeds maximum ({MAX_REPEAT})"
                        )));
                    }
                    if max < min {
                        return Err(CliError::InvalidPattern(format!(
                            "invalid repetition range {{{min},{max}}}"
                        )));
                    }
                    Ok(Some((min, Some(max))))
                } else {
                    self.pos = saved;
                    Ok(None)
                }
            }
            _ => {
                self.pos = saved;
                Ok(None)
            }
        }
    }

    fn parse_uint(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut value = 0usize;
        while let Some(c) = self.peek() {
            let Some(digit) = c.to_digit(10) else {
                break;
            };
            self.next();
            value = value
                .saturating_mul(10)
                .saturating_add(usize::try_from(digit).unwrap_or(0));
        }
        (self.pos > start).then_some(value)
    }
}

/// A compiled Thompson NFA.
#[derive(Debug)]
pub struct Nfa {
    insts: Vec<Inst>,
    start: usize,
}

struct Compiler {
    insts: Vec<Inst>,
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> Result<usize, CliError> {
        if self.insts.len() >= MAX_NFA_STATES {
            return Err(CliError::InvalidPattern(
                "pattern is too complex".to_owned(),
            ));
        }
        let idx = self.insts.len();
        self.insts.push(inst);
        Ok(idx)
    }

    /// Compiles `expr` to transition into `after`, returning its entry state.
    fn compile(&mut self, expr: &Expr, after: usize) -> Result<usize, CliError> {
        match expr {
            Expr::Empty => Ok(after),
            Expr::Pred(pred) => self.emit(Inst::Char {
                pred: pred.clone(),
                next: after,
            }),
            Expr::StartOfLine => self.emit(Inst::StartOfLine { next: after }),
            Expr::EndOfLine => self.emit(Inst::EndOfLine { next: after }),
            Expr::WordBoundary => self.emit(Inst::WordBoundary { next: after }),
            Expr::NotWordBoundary => self.emit(Inst::NotWordBoundary { next: after }),
            Expr::Concat(parts) => {
                let mut next = after;
                for part in parts.iter().rev() {
                    next = self.compile(part, next)?;
                }
                Ok(next)
            }
            Expr::Alt(branches) => {
                let mut iter = branches.iter().rev();
                let Some(last) = iter.next() else {
                    return Ok(after);
                };
                let mut acc = self.compile(last, after)?;
                for branch in iter {
                    let b_start = self.compile(branch, after)?;
                    acc = self.emit(Inst::Split { a: b_start, b: acc })?;
                }
                Ok(acc)
            }
            Expr::Repeat { inner, min, max } => {
                // Build tail first: either unbounded loop or (max - min) optional copies.
                let mut next = match max {
                    None => {
                        // Zero-or-more loop: split -> body -> jump(split), or after.
                        let split_idx = self.emit(Inst::Split { a: 0, b: after })?;
                        let body_start = self.compile(inner, split_idx)?;
                        if let Some(Inst::Split { a, .. }) = self.insts.get_mut(split_idx) {
                            *a = body_start;
                        }
                        split_idx
                    }
                    Some(max_count) => {
                        let optional = max_count.saturating_sub(*min);
                        let mut cur = after;
                        for _ in 0..optional {
                            let body = self.compile(inner, cur)?;
                            cur = self.emit(Inst::Split { a: body, b: cur })?;
                        }
                        cur
                    }
                };
                // Prepend `min` required copies.
                for _ in 0..*min {
                    next = self.compile(inner, next)?;
                }
                Ok(next)
            }
        }
    }
}

impl Nfa {
    fn compile(pattern: &str, ignore_case: bool) -> Result<Self, CliError> {
        let ast = Parser::new(pattern, ignore_case).parse_all()?;
        let mut compiler = Compiler { insts: Vec::new() };
        let match_state = compiler.emit(Inst::Match)?;
        let start = compiler.compile(&ast, match_state)?;
        Ok(Self {
            insts: compiler.insts,
            start,
        })
    }

    fn is_match(&self, line: &[u8]) -> bool {
        let text = String::from_utf8_lossy(line);
        let chars: Vec<char> = text.chars().collect();
        let state_count = self.insts.len();
        let mut current = Vec::new();
        let mut next = Vec::new();
        let mut seen = vec![0u64; state_count];
        let mut generation = 1u64;

        // Unanchored search: a match may start at any character position `0..=chars.len()`.
        for pos in 0..=chars.len() {
            let prev_is_word = pos
                .checked_sub(1)
                .and_then(|i| chars.get(i))
                .is_some_and(|&c| is_word_char(c));
            let curr_is_word = chars.get(pos).is_some_and(|&c| is_word_char(c));
            let pos_ctx = PosContext {
                at_start: pos == 0,
                at_end: pos == chars.len(),
                at_word_boundary: prev_is_word != curr_is_word,
            };
            generation = generation.wrapping_add(1);
            if generation == 0 {
                seen.fill(0);
                generation = 1;
            }
            // Carry over active states from previous step, plus start a new thread at `self.start`.
            let mut seeds = Vec::with_capacity(current.len().saturating_add(1));
            seeds.extend_from_slice(&current);
            seeds.push(self.start);
            current.clear();

            if self.epsilon_closure(&seeds, pos_ctx, &mut current, &mut seen, generation) {
                return true;
            }

            let Some(&ch) = chars.get(pos) else {
                break;
            };

            next.clear();
            for &state in &current {
                if let Some(Inst::Char { pred, next: target }) = self.insts.get(state)
                    && pred.matches(ch)
                {
                    next.push(*target);
                }
            }
            std::mem::swap(&mut current, &mut next);
        }

        false
    }

    fn epsilon_closure(
        &self,
        seeds: &[usize],
        pos: PosContext,
        out: &mut Vec<usize>,
        seen: &mut [u64],
        generation: u64,
    ) -> bool {
        let mut stack: Vec<usize> = seeds.to_vec();
        while let Some(state) = stack.pop() {
            let Some(mark) = seen.get_mut(state) else {
                continue;
            };
            if *mark == generation {
                continue;
            }
            *mark = generation;
            match self.insts.get(state) {
                Some(Inst::Match) => return true,
                Some(Inst::Split { a, b }) => {
                    stack.push(*b);
                    stack.push(*a);
                }
                Some(Inst::StartOfLine { next }) => {
                    if pos.at_start {
                        stack.push(*next);
                    }
                }
                Some(Inst::EndOfLine { next }) => {
                    if pos.at_end {
                        stack.push(*next);
                    }
                }
                Some(Inst::WordBoundary { next }) => {
                    if pos.at_word_boundary {
                        stack.push(*next);
                    }
                }
                Some(Inst::NotWordBoundary { next }) => {
                    if !pos.at_word_boundary {
                        stack.push(*next);
                    }
                }
                Some(Inst::Char { .. }) => out.push(state),
                None => {}
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy)]
struct PosContext {
    at_start: bool,
    at_end: bool,
    at_word_boundary: bool,
}
