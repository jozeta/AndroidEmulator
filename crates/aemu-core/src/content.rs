//! [`Content`]: device output or typed text whose `Debug` shows only its size.

use std::fmt;
use std::ops::{Deref, DerefMut};

/// Text or bytes that may hold a secret (file contents, shell output, typed
/// input, command history). It is used like the value it holds (through
/// `Deref`); only its `Debug` differs: it prints the size, never the text, so
/// a debug print of a command or an update can't leak it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Content<T>(pub T);

impl<T> Content<T> {
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> From<T> for Content<T> {
    fn from(value: T) -> Self {
        Content(value)
    }
}

impl From<&str> for Content<String> {
    fn from(value: &str) -> Self {
        Content(value.to_owned())
    }
}

impl<T> Deref for Content<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for Content<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

/// How a [`Content`] describes its size.
pub trait Size {
    fn size(&self) -> String;
}

impl Size for Vec<u8> {
    fn size(&self) -> String {
        format!("{} bytes", self.len())
    }
}

impl Size for String {
    fn size(&self) -> String {
        format!("{} bytes", self.len())
    }
}

impl Size for Vec<String> {
    fn size(&self) -> String {
        format!("{} lines", self.len())
    }
}

impl Size for Vec<crate::FileMatch> {
    fn size(&self) -> String {
        format!("{} matches", self.len())
    }
}

impl Size for Vec<crate::StringRun> {
    fn size(&self) -> String {
        format!("{} strings", self.len())
    }
}

impl<T: Size> fmt::Debug for Content<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{}>", self.0.size())
    }
}
