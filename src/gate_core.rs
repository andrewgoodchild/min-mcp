//! What has to be true before a tool call goes to an upstream. Proved:
//! `proofs/gate` compiles this very file and translates it to Lean.
//!
//! A call gets through in three steps, each of which takes what the one before
//! it gave: [`see`], [`clear`], [`permit`]. The fields are private, so nothing
//! else in min-mcp can make a [`Permit`], and sending a call uses one up.

/// What the config asks for.
pub struct Settings {
    /// `scopes.report_only`
    pub scopes_report_only: bool,
    /// There is no `authorizer:`.
    pub no_authorizer: bool,
    /// Its `report_only` and `fail_open`.
    pub authorizer_report_only: bool,
    pub fail_open: bool,
    /// `lost_write_hold_s` isn't 0
    pub hold_writes: bool,
    /// `log_before_send`
    pub log_before_send: bool,
}

/// What the authorizer said.
pub enum Verdict {
    /// There is none to ask.
    NotAsked,
    Allow,
    Deny,
    /// It gave no usable answer.
    NoAnswer,
}

/// A tool that this caller may know about.
pub struct Visible<T> {
    tool: T,
}

/// A tool that this caller may call, with the arguments the verdict was about.
pub struct Cleared<T> {
    tool: T,
}

/// Leave to send one call, once.
pub struct Permit<T> {
    tool: T,
}

/// Step 1. `granted`: do the scope rules grant the tool to the caller?
pub fn see<T>(settings: &Settings, tool: T, granted: bool) -> Option<Visible<T>> {
    if granted || settings.scopes_report_only {
        Some(Visible { tool })
    } else {
        None
    }
}

/// Step 2. `verdict`: what the authorizer said of this call.
pub fn clear<T>(settings: &Settings, visible: Visible<T>, verdict: &Verdict) -> Option<Cleared<T>> {
    let yes = match verdict {
        Verdict::NotAsked => settings.no_authorizer,
        Verdict::Allow => true,
        Verdict::Deny => settings.authorizer_report_only,
        Verdict::NoAnswer => settings.fail_open || settings.authorizer_report_only,
    };
    if yes {
        Some(Cleared { tool: visible.tool })
    } else {
        None
    }
}

/// Step 3, right before each send. `held`: is it a write that will be held
/// until its outcome is known? `logged`: is it in the audit log?
pub fn permit<T>(settings: &Settings, cleared: Cleared<T>, read_only: bool, held: bool, logged: bool) -> Option<Permit<T>> {
    if settings.hold_writes && !read_only && !held {
        return None;
    }
    if settings.log_before_send && !logged {
        return None;
    }
    Some(Permit { tool: cleared.tool })
}

impl<T> Visible<T> {
    pub fn tool(&self) -> &T {
        &self.tool
    }
}

impl<T> Cleared<T> {
    pub fn tool(&self) -> &T {
        &self.tool
    }

    /// The same clearance for a further page of the same call.
    pub fn page(&self) -> Cleared<&T> {
        Cleared { tool: &self.tool }
    }
}

impl<T> Permit<T> {
    /// Use it up: the tool to call.
    pub fn tool(self) -> T {
        self.tool
    }
}
