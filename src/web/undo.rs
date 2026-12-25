//! Undo for things removed from the dashboard.
//!
//! What was removed is kept in memory for a few minutes under a random id
//! that only the page that removed it is told. It isn't sent to the page
//! itself: alert targets hold tokens the page never sees.

use super::*;

const KEEP: Duration = Duration::from_secs(10 * 60);
const MOST: usize = 20;

pub(super) enum Removed {
    Device { network: String, device: Box<crate::store::Forgotten> },
    Devices { network: String, devices: Vec<crate::store::Forgotten> },
    Room { network: String, spot: Box<crate::coverage::Spot> },
    Alert(alerts::AlertTarget),
}

#[derive(Default)]
pub(super) struct Undos(Vec<(String, std::time::Instant, Removed)>);

impl Undos {
    /// Keeps `removed` for a while and returns the id that brings it back.
    pub(super) fn keep(&mut self, removed: Removed) -> String {
        self.0.retain(|(_, at, _)| at.elapsed() < KEEP);
        if self.0.len() >= MOST {
            self.0.remove(0);
        }
        let id = random_token();
        self.0.push((id.clone(), std::time::Instant::now(), removed));
        id
    }

    fn take(&mut self, id: &str) -> Option<Removed> {
        self.0.retain(|(_, at, _)| at.elapsed() < KEEP);
        let i = self.0.iter().position(|(k, ..)| k == id)?;
        Some(self.0.remove(i).2)
    }

    /// Forgets everything that could be brought back.
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

/// The answer to a removal: the id to undo it with.
pub(super) fn removed(state: &AppState, what: Removed) -> Json<serde_json::Value> {
    Json(json!({ "undo": state.undos.locked().keep(what) }))
}

pub(super) async fn undo(State(state): State<Shared>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let what = state
        .undos
        .locked()
        .take(&id)
        .ok_or_else(|| ApiError(StatusCode::GONE, "It's too late to undo that.".into()))?;
    match what {
        // Back to the network it came from, even if this computer has moved.
        Removed::Device { network, device } => {
            let mut cur = current(&state);
            if cur.key == network {
                cur.update(&state.workspace, |inv| inv.unforget(*device))?;
            } else {
                state.workspace.update(&network, |inv| inv.unforget(*device))?;
            }
        }
        Removed::Devices { network, devices } => {
            let back = |inv: &mut Inventory| devices.into_iter().rev().for_each(|d| inv.unforget(d));
            let mut cur = current(&state);
            if cur.key == network {
                cur.update(&state.workspace, back)?;
            } else {
                state.workspace.update(&network, back)?;
            }
        }
        Removed::Room { network, spot } => {
            crate::coverage::Survey::update(&state.workspace, &network, |s| s.restore(*spot))?;
        }
        Removed::Alert(target) => {
            settings(&state).update(state.workspace.root(), |s| {
                if !s.alerts.iter().any(|a| a.id() == target.id()) {
                    s.alerts.push(target);
                }
            })?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}
