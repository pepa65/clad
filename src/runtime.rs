//! Runtime variable context for task execution.
//!
//! Maintains a map of registered variable names → their values,
//! populated during plan/apply as tasks execute. Provides expression
//! evaluation for Ansible-style `when:` conditions.

use std::collections::HashMap;

/// Runtime context holding registered variables from task execution.
#[derive(Debug, Default)]
pub struct Context {
    vars: HashMap<String, RegisteredVar>,
}

/// Result of a task execution, stored under a registered variable name.
#[derive(Debug, Clone)]
pub struct RegisteredVar {
    /// Whether the task changed anything
    pub changed: bool,
    /// Whether the task failed
    pub failed: bool,
    /// Whether the task was skipped
    pub skipped: bool,
    /// Command stdout (for command/shell tasks)
    pub stdout: String,
    /// Command stderr
    pub stderr: String,
    /// Exit code
    pub rc: i32,
    /// Stat result (for stat tasks)
    pub stat: Option<StatResult>,
    /// Number of matched items (for find tasks)
    pub matched: i64,
}

/// Result of a stat check on a remote path.
#[derive(Debug, Clone)]
pub struct StatResult {
    pub exists: bool,
    pub isdir: bool,
    pub islnk: bool,
    pub isreg: bool,
    pub size: u64,
    pub mode: String,
}

impl Default for RegisteredVar {
    fn default() -> Self {
        Self {
            changed: false,
            failed: false,
            skipped: false,
            stdout: String::new(),
            stderr: String::new(),
            rc: 0,
            stat: None,
            matched: 0,
        }
    }
}

impl Context {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a variable with the given name.
    pub fn set(&mut self, name: &str, var: RegisteredVar) {
        self.vars.insert(name.to_string(), var);
    }

    /// Get a registered variable by name.
    pub fn get(&self, name: &str) -> Option<&RegisteredVar> {
        self.vars.get(name)
    }

    /// Evaluate a `when:` expression against the current context.
    ///
    /// Returns `true` if the condition is met (task should run).
    /// Returns `None` if the expression can't be evaluated (unknown variables).
    ///
    /// Supported expressions:
    /// - `var.stat.exists` / `not var.stat.exists`
    /// - `var.stat.isdir` / `var.stat.islnk` / `var.stat.isreg`
    /// - `var.changed` / `not var.changed`
    /// - `var.failed` / `var.skipped`
    /// - `var.rc == 0` / `var.rc != 0`
    /// - `var.stdout | length > 0`
    /// - `var.matched > 0` / `var.matched == 0`
    /// - `var is defined` / `var is not defined`
    /// - `var is succeeded` / `var is failed`
    /// - `not X` (negation)
    /// - `X and Y` / `X or Y` (compound)
    /// - `true` / `false`
    pub fn eval_when(&self, expr: &str) -> Option<bool> {
        let expr = expr.trim();

        // Boolean literals
        if expr == "true" || expr == "True" {
            return Some(true);
        }
        if expr == "false" || expr == "False" {
            return Some(false);
        }

        // Handle `or` (lower precedence than `and`)
        if let Some(result) = self.try_split_or(expr) {
            return result;
        }

        // Handle `and`
        if let Some(result) = self.try_split_and(expr) {
            return result;
        }

        // Handle `not X`
        if let Some(inner) = expr.strip_prefix("not ") {
            return self.eval_when(inner.trim()).map(|v| !v);
        }

        // Handle parenthesized expressions
        if expr.starts_with('(') && expr.ends_with(')') {
            return self.eval_when(&expr[1..expr.len() - 1]);
        }

        // `var is defined` / `var is not defined`
        if let Some(var_name) = expr.strip_suffix(" is defined") {
            return Some(self.vars.contains_key(var_name.trim()));
        }
        if let Some(var_name) = expr.strip_suffix(" is not defined") {
            return Some(!self.vars.contains_key(var_name.trim()));
        }

        // `var is succeeded` → !failed
        if let Some(var_name) = expr.strip_suffix(" is succeeded") {
            return self.vars.get(var_name.trim()).map(|v| !v.failed);
        }
        // `var is failed`
        if let Some(var_name) = expr.strip_suffix(" is failed") {
            return self.vars.get(var_name.trim()).map(|v| v.failed);
        }
        // `var is changed`
        if let Some(var_name) = expr.strip_suffix(" is changed") {
            return self.vars.get(var_name.trim()).map(|v| v.changed);
        }

        // Dotted access: var.stat.exists, var.changed, var.rc, var.stdout, var.matched
        if expr.contains('.') {
            return self.eval_dotted(expr);
        }

        // Comparison operators: ==, !=, >, <, >=, <=
        if let Some(result) = self.eval_comparison(expr) {
            return Some(result);
        }

        // Jinja2 filter: `var.stdout | length > 0`
        if expr.contains(" | ") {
            return self.eval_filter(expr);
        }

        // Single variable name → truthiness
        if let Some(var) = self.vars.get(expr) {
            return Some(!var.failed && !var.skipped);
        }

        // Unknown expression
        None
    }

    /// Try to split on ` or ` (lowest precedence)
    fn try_split_or(&self, expr: &str) -> Option<Option<bool>> {
        // Split on " or " but not inside parentheses
        let parts = split_preserving_parens(expr, " or ");
        if parts.len() <= 1 {
            return None;
        }
        let mut result = false;
        for part in &parts {
            match self.eval_when(part) {
                Some(true) => return Some(Some(true)),
                Some(false) => {}
                None => return Some(None),
            }
        }
        Some(Some(result))
    }

    /// Try to split on ` and ` (higher precedence than or)
    fn try_split_and(&self, expr: &str) -> Option<Option<bool>> {
        let parts = split_preserving_parens(expr, " and ");
        if parts.len() <= 1 {
            return None;
        }
        for part in &parts {
            match self.eval_when(part) {
                Some(false) => return Some(Some(false)),
                Some(true) => {}
                None => return Some(None),
            }
        }
        Some(Some(true))
    }

    /// Evaluate a dotted expression like `var.stat.exists` or `var.changed`
    fn eval_dotted(&self, expr: &str) -> Option<bool> {
        // Handle filter within dotted FIRST: `var.stdout | length > 0`
        // (must come before comparison check, since filter expressions contain operators)
        if expr.contains(" | ") {
            return self.eval_filter(expr);
        }

        // Handle comparison within dotted: `var.rc == 0`, `var.matched > 0`
        for op in &[" == ", " != ", " >= ", " <= ", " > ", " < "] {
            if let Some(idx) = expr.find(op) {
                let lhs = expr[..idx].trim();
                let rhs = expr[idx + op.len()..].trim();
                let lhs_val = self.resolve_value(lhs)?;
                let rhs_val = parse_value(rhs);
                return Some(compare_values(&lhs_val, &rhs_val, op.trim()));
            }
        }

        // Plain dotted access → resolve to bool
        let val = self.resolve_value(expr)?;
        Some(value_to_bool(&val))
    }

    /// Resolve a dotted path to a value
    fn resolve_value(&self, path: &str) -> Option<Value> {
        let parts: Vec<&str> = path.split('.').collect();
        if parts.is_empty() {
            return None;
        }

        let var = self.vars.get(parts[0])?;

        if parts.len() == 1 {
            return Some(Value::Bool(!var.failed && !var.skipped));
        }

        match parts[1] {
            "stat" => {
                let stat = var.stat.as_ref()?;
                if parts.len() == 2 {
                    return Some(Value::Bool(stat.exists));
                }
                match parts.get(2).copied()? {
                    "exists" => Some(Value::Bool(stat.exists)),
                    "isdir" => Some(Value::Bool(stat.isdir)),
                    "islnk" => Some(Value::Bool(stat.islnk)),
                    "isreg" => Some(Value::Bool(stat.isreg)),
                    "size" => Some(Value::Int(stat.size as i64)),
                    "mode" => Some(Value::Str(stat.mode.clone())),
                    _ => None,
                }
            }
            "changed" => Some(Value::Bool(var.changed)),
            "failed" => Some(Value::Bool(var.failed)),
            "skipped" => Some(Value::Bool(var.skipped)),
            "rc" => Some(Value::Int(var.rc as i64)),
            "stdout" => Some(Value::Str(var.stdout.clone())),
            "stderr" => Some(Value::Str(var.stderr.clone())),
            "matched" => Some(Value::Int(var.matched)),
            _ => None,
        }
    }

    /// Evaluate a comparison expression (without dots)
    fn eval_comparison(&self, expr: &str) -> Option<bool> {
        for op in &[" == ", " != ", " >= ", " <= ", " > ", " < "] {
            if let Some(idx) = expr.find(op) {
                let lhs = expr[..idx].trim();
                let rhs = expr[idx + op.len()..].trim();

                let lhs_val = if lhs.contains('.') {
                    self.resolve_value(lhs)?
                } else {
                    parse_value(lhs)
                };

                let rhs_val = parse_value(rhs);
                return Some(compare_values(&lhs_val, &rhs_val, op.trim()));
            }
        }
        None
    }

    /// Evaluate a Jinja2 filter expression like `var.stdout | length > 0`
    fn eval_filter(&self, expr: &str) -> Option<bool> {
        let pipe_idx = expr.find(" | ")?;
        let var_part = expr[..pipe_idx].trim();
        let filter_part = expr[pipe_idx + 3..].trim();

        let val = self.resolve_value(var_part)?;

        // `length > 0`, `length == 0`, etc.
        if filter_part.starts_with("length") {
            let len = match &val {
                Value::Str(s) => s.len() as i64,
                Value::Int(n) => n.to_string().len() as i64,
                Value::Bool(_) => 1,
            };

            let rest = filter_part.strip_prefix("length")?.trim();
            if rest.is_empty() {
                return Some(len > 0);
            }

            for op in &["== ", "!= ", ">= ", "<= ", "> ", "< "] {
                if let Some(num_str) = rest.strip_prefix(op) {
                    let num: i64 = num_str.trim().parse().ok()?;
                    return Some(compare_ints(len, num, op.trim()));
                }
            }
        }

        // `default(value) | bool` and similar — can't fully evaluate without
        // knowing the Jinja2 context, return None
        if filter_part.starts_with("default(") {
            // Extract default value
            if let Some(end) = filter_part.find(')') {
                let default_str = &filter_part[8..end].trim_matches('\'').trim_matches('"');
                match default_str.to_lowercase().as_str() {
                    "false" | "0" | "" => return Some(false),
                    "true" | "1" => return Some(true),
                    _ => {}
                }
            }
        }

        None
    }
}

// ─── Value type for expression evaluation ───────────────────────────────────

#[derive(Debug, Clone)]
enum Value {
    Bool(bool),
    Int(i64),
    Str(String),
}

fn value_to_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Int(n) => *n != 0,
        Value::Str(s) => !s.is_empty(),
    }
}

fn parse_value(s: &str) -> Value {
    let s = s.trim().trim_matches('\'').trim_matches('"');
    if s == "true" || s == "True" {
        return Value::Bool(true);
    }
    if s == "false" || s == "False" {
        return Value::Bool(false);
    }
    if let Ok(n) = s.parse::<i64>() {
        return Value::Int(n);
    }
    Value::Str(s.to_string())
}

fn compare_values(lhs: &Value, rhs: &Value, op: &str) -> bool {
    // Try numeric comparison first
    let (ln, rn) = match (lhs, rhs) {
        (Value::Int(a), Value::Int(b)) => (Some(*a), Some(*b)),
        (Value::Int(a), Value::Str(s)) => (Some(*a), s.parse().ok()),
        (Value::Str(s), Value::Int(b)) => (s.parse().ok(), Some(*b)),
        _ => (None, None),
    };

    if let (Some(l), Some(r)) = (ln, rn) {
        return compare_ints(l, r, op);
    }

    // String comparison
    let ls = match lhs {
        Value::Str(s) => s.as_str(),
        Value::Bool(b) => {
            if *b {
                "true"
            } else {
                "false"
            }
        }
        Value::Int(n) => return compare_ints(*n, 0, op), // fallback
    };
    let rs = match rhs {
        Value::Str(s) => s.as_str(),
        Value::Bool(b) => {
            if *b {
                "true"
            } else {
                "false"
            }
        }
        Value::Int(n) => return compare_ints(0, *n, op), // fallback
    };

    match op {
        "==" => ls == rs,
        "!=" => ls != rs,
        ">" => ls > rs,
        "<" => ls < rs,
        ">=" => ls >= rs,
        "<=" => ls <= rs,
        _ => false,
    }
}

fn compare_ints(l: i64, r: i64, op: &str) -> bool {
    match op {
        "==" => l == r,
        "!=" => l != r,
        ">" => l > r,
        "<" => l < r,
        ">=" => l >= r,
        "<=" => l <= r,
        _ => false,
    }
}

/// Split an expression on a separator, but only at the top level
/// (not inside parentheses).
fn split_preserving_parens<'a>(expr: &'a str, sep: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let mut depth = 0;
    let mut last = 0;

    let sep_bytes = sep.as_bytes();
    let expr_bytes = expr.as_bytes();

    let mut i = 0;
    while i < expr_bytes.len() {
        if expr_bytes[i] == b'(' {
            depth += 1;
        } else if expr_bytes[i] == b')' {
            depth -= 1;
        } else if depth == 0 && i + sep_bytes.len() <= expr_bytes.len() {
            if &expr_bytes[i..i + sep_bytes.len()] == sep_bytes {
                parts.push(&expr[last..i]);
                last = i + sep_bytes.len();
                i = last;
                continue;
            }
        }
        i += 1;
    }
    parts.push(&expr[last..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_with_stat(name: &str, exists: bool) -> Context {
        let mut ctx = Context::new();
        ctx.set(
            name,
            RegisteredVar {
                stat: Some(StatResult {
                    exists,
                    isdir: exists,
                    islnk: false,
                    isreg: !exists,
                    size: 0,
                    mode: "0644".into(),
                }),
                ..Default::default()
            },
        );
        ctx
    }

    #[test]
    fn test_stat_exists() {
        let ctx = ctx_with_stat("geoip_stat", true);
        assert_eq!(ctx.eval_when("geoip_stat.stat.exists"), Some(true));
        assert_eq!(ctx.eval_when("not geoip_stat.stat.exists"), Some(false));
    }

    #[test]
    fn test_stat_not_exists() {
        let ctx = ctx_with_stat("geoip_stat", false);
        assert_eq!(ctx.eval_when("geoip_stat.stat.exists"), Some(false));
        assert_eq!(ctx.eval_when("not geoip_stat.stat.exists"), Some(true));
    }

    #[test]
    fn test_changed() {
        let mut ctx = Context::new();
        ctx.set(
            "redis_repo",
            RegisteredVar {
                changed: true,
                ..Default::default()
            },
        );
        assert_eq!(ctx.eval_when("redis_repo.changed"), Some(true));
        assert_eq!(ctx.eval_when("not redis_repo.changed"), Some(false));
    }

    #[test]
    fn test_is_defined() {
        let mut ctx = Context::new();
        ctx.set("myvar", RegisteredVar::default());
        assert_eq!(ctx.eval_when("myvar is defined"), Some(true));
        assert_eq!(ctx.eval_when("other is defined"), Some(false));
        assert_eq!(ctx.eval_when("myvar is not defined"), Some(false));
    }

    #[test]
    fn test_compound() {
        let mut ctx = Context::new();
        ctx.set(
            "a",
            RegisteredVar {
                stat: Some(StatResult {
                    exists: true,
                    isdir: false,
                    islnk: false,
                    isreg: true,
                    size: 100,
                    mode: "0644".into(),
                }),
                ..Default::default()
            },
        );
        ctx.set(
            "b",
            RegisteredVar {
                stat: Some(StatResult {
                    exists: false,
                    isdir: false,
                    islnk: false,
                    isreg: false,
                    size: 0,
                    mode: "0000".into(),
                }),
                ..Default::default()
            },
        );
        assert_eq!(
            ctx.eval_when("a.stat.exists and not b.stat.exists"),
            Some(true)
        );
        assert_eq!(
            ctx.eval_when("a.stat.exists and b.stat.exists"),
            Some(false)
        );
        assert_eq!(ctx.eval_when("a.stat.exists or b.stat.exists"), Some(true));
    }

    #[test]
    fn test_comparison() {
        let mut ctx = Context::new();
        ctx.set(
            "result",
            RegisteredVar {
                rc: 0,
                matched: 5,
                stdout: "hello".into(),
                ..Default::default()
            },
        );
        assert_eq!(ctx.eval_when("result.rc == 0"), Some(true));
        assert_eq!(ctx.eval_when("result.rc != 0"), Some(false));
        assert_eq!(ctx.eval_when("result.matched > 0"), Some(true));
        assert_eq!(ctx.eval_when("result.matched == 0"), Some(false));
    }

    #[test]
    fn test_length_filter() {
        let mut ctx = Context::new();
        ctx.set(
            "cmd",
            RegisteredVar {
                stdout: "something".into(),
                ..Default::default()
            },
        );
        assert_eq!(ctx.eval_when("cmd.stdout | length > 0"), Some(true));

        ctx.set(
            "empty",
            RegisteredVar {
                stdout: String::new(),
                ..Default::default()
            },
        );
        assert_eq!(ctx.eval_when("empty.stdout | length > 0"), Some(false));
    }

    #[test]
    fn test_unknown_var() {
        let ctx = Context::new();
        assert_eq!(ctx.eval_when("unknown.stat.exists"), None);
    }
}
