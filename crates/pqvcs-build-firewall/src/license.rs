//! Bounded SPDX license-expression parsing and allowlist evaluation.
//!
//! Cargo manifests in the dependency graph use both modern SPDX operators and
//! the historical `/` spelling for `OR`. The evaluator is conservative for
//! `AND` (every side must be admissible) and permissive for `OR` exactly where
//! one side offers an approved license, matching cargo-deny's licensing model.

const MAX_EXPRESSION_BYTES: usize = 4096;
const MAX_DEPTH: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    License(String),
    And,
    Or,
    With,
    Open,
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LicenseExpr {
    License(String),
    With(String, String),
    And(Box<LicenseExpr>, Box<LicenseExpr>),
    Or(Box<LicenseExpr>, Box<LicenseExpr>),
}

fn flush_token(text: &mut String, tokens: &mut Vec<Token>) {
    if text.is_empty() {
        return;
    }
    let word = std::mem::take(text);
    let upper = word.to_ascii_uppercase();
    let token = match upper.as_str() {
        "AND" => Token::And,
        "OR" => Token::Or,
        "WITH" => Token::With,
        _ => Token::License(word),
    };
    tokens.push(token);
}

fn tokenize(expression: &str) -> Option<Vec<Token>> {
    if expression.is_empty() || expression.len() > MAX_EXPRESSION_BYTES {
        return None;
    }
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in expression.chars() {
        match ch {
            c if c.is_whitespace() => flush_token(&mut current, &mut tokens),
            '(' => {
                flush_token(&mut current, &mut tokens);
                tokens.push(Token::Open);
            }
            ')' => {
                flush_token(&mut current, &mut tokens);
                tokens.push(Token::Close);
            }
            '/' => {
                flush_token(&mut current, &mut tokens);
                tokens.push(Token::Or);
            }
            '+' | '-' | '.' | ':' | '_' => current.push(ch),
            c if c.is_ascii_alphanumeric() => current.push(c),
            _ => return None,
        }
    }
    flush_token(&mut current, &mut tokens);
    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

struct Parser<'a> {
    tokens: &'a [Token],
    position: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.position)
    }

    fn bump(&mut self) {
        self.position = self.position.saturating_add(1);
    }

    fn parse(mut self, depth: usize) -> Option<LicenseExpr> {
        let expression = self.or(depth)?;
        if self.position == self.tokens.len() {
            Some(expression)
        } else {
            None
        }
    }

    fn or(&mut self, depth: usize) -> Option<LicenseExpr> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut left = self.and(depth.saturating_add(1))?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.bump();
            let right = self.and(depth.saturating_add(1))?;
            left = LicenseExpr::Or(Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn and(&mut self, depth: usize) -> Option<LicenseExpr> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut left = self.primary(depth.saturating_add(1))?;
        while matches!(self.peek(), Some(Token::And)) {
            self.bump();
            let right = self.primary(depth.saturating_add(1))?;
            left = LicenseExpr::And(Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn primary(&mut self, depth: usize) -> Option<LicenseExpr> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.peek()?.clone() {
            Token::Open => {
                self.bump();
                let expression = self.or(depth.saturating_add(1))?;
                if !matches!(self.peek(), Some(Token::Close)) {
                    return None;
                }
                self.bump();
                Some(expression)
            }
            Token::License(license) => {
                self.bump();
                if matches!(self.peek(), Some(Token::With)) {
                    self.bump();
                    let exception = match self.peek()? {
                        Token::License(exception) => exception.clone(),
                        _ => return None,
                    };
                    self.bump();
                    Some(LicenseExpr::With(license, exception))
                } else {
                    Some(LicenseExpr::License(license))
                }
            }
            _ => None,
        }
    }
}

fn evaluate(
    expression: &LicenseExpr,
    approved_licenses: &std::collections::BTreeSet<String>,
    approved_exceptions: &std::collections::BTreeSet<String>,
) -> bool {
    match expression {
        LicenseExpr::License(license) => approved_licenses.contains(license),
        LicenseExpr::With(license, exception) => {
            approved_licenses.contains(license) && approved_exceptions.contains(exception)
        }
        LicenseExpr::And(left, right) => {
            evaluate(left, approved_licenses, approved_exceptions)
                && evaluate(right, approved_licenses, approved_exceptions)
        }
        LicenseExpr::Or(left, right) => {
            evaluate(left, approved_licenses, approved_exceptions)
                || evaluate(right, approved_licenses, approved_exceptions)
        }
    }
}

/// Whether a Cargo license expression offers only allowable AND branches.
#[doc(hidden)]
pub fn license_expression_is_approved(
    expression: &str,
    approved_licenses: &std::collections::BTreeSet<String>,
) -> bool {
    let approved_exceptions = std::collections::BTreeSet::new();
    tokenize(expression)
        .and_then(|tokens| {
            Parser {
                tokens: &tokens,
                position: 0,
            }
            .parse(0)
        })
        .is_some_and(|parsed| evaluate(&parsed, approved_licenses, &approved_exceptions))
}
