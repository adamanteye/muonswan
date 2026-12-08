//! connection ownership and the strongSwan eventfd queue.

use std::{collections::VecDeque, rc::Rc};

use kernel_rust_protocol::{self as rpc, notification::Notification};

use super::State;

pub struct Session {
    pub owner: Rc<Notification>,
    pub config: rpc::SessionConfig,
    events: VecDeque<rpc::Event>,
}

impl State {
    pub fn open(
        &mut self,
        owner: Rc<Notification>,
        config: rpc::SessionConfig,
    ) -> rpc::Result<()> {
        // a connection owns its policy, SA and notification state for the session's lifetime.
        if self.session.is_some() {
            return Err(rpc::Error::SessionBusy);
        }
        self.session = Some(Session { owner, config, events: VecDeque::new() });
        Ok(())
    }

    pub fn check(&self, owner: &Rc<Notification>) -> rpc::Result<&Session> {
        self.session
            .as_ref()
            .filter(|session| Rc::ptr_eq(&session.owner, owner))
            .ok_or(rpc::Error::InvalidSession)
    }

    pub fn close(&mut self, owner: &Rc<Notification>) -> rpc::Result<()> {
        self.check(owner)?;
        // charon removes owned SAs and policies before releasing its session.
        if !self.tunnels.is_empty() {
            return Err(rpc::Error::Kernel(libc::EBUSY));
        }
        self.reset();
        Ok(())
    }

    pub fn reset(&mut self) {
        self.tunnels.clear();
        self.inbound.clear();
        self.reservations.clear();
        self.session = None;
        self.wake_timer();
    }

    pub fn fail(&mut self) {
        if let Some(session) = &self.session {
            let _ = session.owner.notify();
        }
        self.reset();
    }

    pub fn push_event(&mut self, event: rpc::Event) {
        let Some(session) = &mut self.session else { return };
        // an undrained queue must not grow indefinitely or silently lose a hard expiry.
        if session.events.len() >= 4096 {
            eprintln!("muonswan: event queue overflow, retiring the session");
            self.fail();
            return;
        }
        if session.events.is_empty()
            && let Err(error) = session.owner.notify()
        {
            eprintln!("muonswan: eventfd notification failed: {error}");
            self.reset();
            return;
        }
        session.events.push_back(event);
    }

    pub fn events(&mut self, owner: &Rc<Notification>) -> rpc::Result<Vec<rpc::Event>> {
        self.check(owner)?;
        let session = self.session.as_mut().unwrap();
        let length = session.events.len().min(64);
        Ok(session.events.drain(..length).collect())
    }
}
