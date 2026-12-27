//! Which tools a caller's scopes grant. Proved: `proofs/scopes` compiles this
//! very file and translates it to Lean. Plain loops over bytes, which is what
//! the translation handles.

/// The scope rules and the scopes one caller holds, read by position.
pub trait Policy {
    fn rules(&self) -> usize;
    fn scope(&self, rule: usize) -> &[u8];
    fn patterns(&self, rule: usize) -> usize;
    fn pattern(&self, rule: usize, i: usize) -> &[u8];
    fn held(&self) -> usize;
    fn holds(&self, i: usize) -> &[u8];
}

fn begins_with(text: &[u8], prefix: &[u8]) -> bool {
    if text.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if text[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Exact match, or prefix match when the pattern ends with `*`.
pub fn matches(pattern: &[u8], id: &[u8]) -> bool {
    let n = pattern.len();
    if n > 0 && pattern[n - 1] == b'*' {
        begins_with(id, &pattern[..n - 1])
    } else {
        id.len() == n && begins_with(id, pattern)
    }
}

/// Does the caller hold the scope that `rule` is about?
fn held<P: Policy>(policy: &P, rule: usize) -> bool {
    let mut i = 0;
    while i < policy.held() {
        let scope = policy.scope(rule);
        let has = policy.holds(i);
        if has.len() == scope.len() && begins_with(has, scope) {
            return true;
        }
        i += 1;
    }
    false
}

/// Does `rule` name the tool?
fn covers<P: Policy>(policy: &P, rule: usize, id: &[u8]) -> bool {
    let mut i = 0;
    while i < policy.patterns(rule) {
        if matches(policy.pattern(rule, i), id) {
            return true;
        }
        i += 1;
    }
    false
}

/// Is the tool visible to the caller? With no rules, every tool is.
pub fn allowed<P: Policy>(policy: &P, id: &[u8]) -> bool {
    if policy.rules() == 0 {
        return true;
    }
    let mut rule = 0;
    while rule < policy.rules() {
        if held(policy, rule) && covers(policy, rule, id) {
            return true;
        }
        rule += 1;
    }
    false
}
