//! What a composite does next. Proved: `proofs/workflows` compiles this very
//! file and translates it to Lean.
//!
//! The caller asks [`Run::next`], makes that call, and hands what came of it
//! to [`Run::report`], until it is over.

/// A step, as far as the order of things goes.
pub struct Step {
    /// Its tool may change something. So may any that doesn't say it only reads.
    pub writes: bool,
    /// How often to send it again when no answer came. Writes never are.
    pub retries: u32,
}

/// What came of a call.
pub enum Outcome {
    Done,
    /// It was refused here, or the upstream answered with an error.
    Failed,
    /// It was sent, and no answer came. It may have taken effect.
    Lost,
}

pub enum Next {
    /// Make the call of this step.
    Call(usize),
    /// Every step is done.
    Finished,
    /// This step failed. No other is to run.
    Stopped(usize),
}

/// Whether to run a composite again that stopped.
pub enum Again {
    /// No step can have changed anything.
    Safe,
    /// Steps that wrote are done, and would be done again.
    Repeats,
    /// The step that failed is a write that may have taken effect.
    Unclear,
}

pub struct Run {
    steps: Vec<Step>,
    step: usize,
    /// How often this step was sent again.
    again: u32,
    stopped: bool,
    wrote: bool,
    lost: bool,
}

impl Run {
    pub fn new(steps: Vec<Step>) -> Run {
        Run { steps, step: 0, again: 0, stopped: false, wrote: false, lost: false }
    }

    pub fn next(&self) -> Next {
        if self.stopped {
            Next::Stopped(self.step)
        } else if self.step < self.steps.len() {
            Next::Call(self.step)
        } else {
            Next::Finished
        }
    }

    /// What came of the call that [`Run::next`] asked for.
    pub fn report(&mut self, outcome: Outcome) {
        if self.stopped || self.step >= self.steps.len() {
            return;
        }
        let writes = self.steps[self.step].writes;
        let retries = self.steps[self.step].retries;
        match outcome {
            Outcome::Done => {
                if writes {
                    self.wrote = true;
                }
                self.step += 1;
                self.again = 0;
            }
            Outcome::Failed => self.stopped = true,
            Outcome::Lost => {
                if writes {
                    self.lost = true;
                    self.stopped = true;
                } else if self.again < retries {
                    self.again += 1;
                } else {
                    self.stopped = true;
                }
            }
        }
    }

    pub fn run_again(&self) -> Again {
        if self.wrote {
            Again::Repeats
        } else if self.lost {
            Again::Unclear
        } else {
            Again::Safe
        }
    }
}
