// Copyright (c) 2026 Proton AG
//
// This file is part of ProtonVPN.
//
// ProtonVPN is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// ProtonVPN is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with ProtonVPN.  If not, see <https://www.gnu.org/licenses/>.

//! Operating system capabilities for muon clients that run on the real network of the host, driven
//! by a tokio runtime.

use async_compat::Compat;
use futures::TryFutureExt as _;
use muon::cookie_store::{CookieStore, CookieStoreSetResult};
use muon::rt::{
    Monotonic, MuonSystemTime, OperatingSystem, Resolve, SinceUnixEpoch as _, SystemTimeFactory,
    TcpConnect,
};
use pvpnclient::cookie_store;
use pvpnclient::url::Url;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone)]
pub struct TimeCapability {
    at_start: std::time::Instant,
}

impl Default for TimeCapability {
    fn default() -> Self {
        Self {
            at_start: std::time::Instant::now(),
        }
    }
}

impl muon::rt::Sleep for TimeCapability {
    type Sleep<'a>
        = Pin<Box<dyn Future<Output = ()> + Send + Sync + 'a>>
    where
        Self: 'a;

    fn sleep(&self, duration: std::time::Duration) -> Self::Sleep<'static> {
        Box::pin(tokio::time::sleep(duration))
    }
}

impl muon::rt::InstantFactory for TimeCapability {
    type Instant = muon::rt::MuonInstant;

    fn now(&self) -> Self::Instant {
        muon::rt::MuonInstant::from_duration(std::time::Instant::now() - self.at_start)
    }
}

unsafe impl Monotonic for TimeCapability {}

impl SystemTimeFactory for TimeCapability {
    type SystemTime = MuonSystemTime;

    fn now(&self) -> Self::SystemTime {
        MuonSystemTime::since_unix_epoch(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("failed to get time"),
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct MyTcpConnector;

impl TcpConnect for MyTcpConnector {
    type Socket = Compat<tokio::net::TcpStream>;
    type Err = std::io::Error;

    fn tcp_connect(
        &self,
        addr: std::net::SocketAddr,
    ) -> impl Future<Output = Result<Self::Socket, Self::Err>> {
        tokio::net::TcpStream::connect(addr).map_ok(Compat::new)
    }
}

#[derive(Debug, Clone, Default)]
pub struct MyResolver;

impl Resolve for MyResolver {
    fn resolve(
        &self,
        host: &str,
    ) -> impl std::future::Future<Output = std::result::Result<Vec<std::net::IpAddr>, Self::Err>>
    {
        tokio::net::lookup_host(format!("{host}:80"))
            .map_ok(|addresses| addresses.map(|addr| addr.ip()).collect())
    }

    type Err = std::io::Error;
}

#[derive(Debug, Clone, Default)]
pub struct MyOperatingSystem {
    time: TimeCapability,
    dialer: MyTcpConnector,
    resolver: MyResolver,
}

impl OperatingSystem for MyOperatingSystem {
    type Resolver = MyResolver;
    type TcpConnector = MyTcpConnector;
    type Time = TimeCapability;

    fn get_time_capabilities(&self) -> &Self::Time {
        &self.time
    }

    fn get_tcp_connector(&self) -> &Self::TcpConnector {
        &self.dialer
    }

    fn get_resolver(&self) -> &Self::Resolver {
        &self.resolver
    }
}

#[derive(Debug)]
pub struct MuonCookieStore {
    cookies: Arc<RwLock<Vec<cookie_store::RawCookie<'static>>>>,
}

impl MuonCookieStore {
    pub fn new(cookies: Arc<RwLock<Vec<cookie_store::RawCookie<'static>>>>) -> Self {
        Self { cookies }
    }

    /// A store that starts with `cookies`, for example the ones that came with a fork selector.
    pub fn with_cookies(cookies: Vec<cookie_store::RawCookie<'static>>) -> Self {
        Self::new(Arc::new(RwLock::new(cookies)))
    }
}

impl CookieStore for MuonCookieStore {
    fn set(&mut self, cookie: cookie_store::Cookie, _url: &Url) -> CookieStoreSetResult {
        let mut cookies = self.cookies.write().unwrap();
        // A cookie the API sends again replaces the one we have (e.g. a rotated session cookie).
        cookies.retain(|existing| !existing.name().eq_ignore_ascii_case(cookie.name()));
        cookies.push(cookie.into_owned().into());
        CookieStoreSetResult::Pass
    }

    fn get(&self, _url: &Url) -> Vec<cookie_store::RawCookie<'_>> {
        self.cookies.read().unwrap().clone()
    }
}

#[derive(Debug, Clone)]
pub struct TokioExecutor;

impl muon::rt::Spawn for TokioExecutor {
    fn spawn_obj(
        &self,
        future: muon::rt::FutureObj<'static, ()>,
    ) -> Result<(), muon::rt::SpawnError> {
        let _ = tokio::spawn(future);
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_the_api_sends_again_replaces_the_stored_one() {
        let url = Url::parse("https://vpn-api.proton.me/").unwrap();
        let mut store = MuonCookieStore::with_cookies(vec![
            cookie_store::RawCookie::new("Session-Id", "old"),
            cookie_store::RawCookie::new("Tag", "kept"),
        ]);

        let rotated = cookie_store::Cookie::parse("Session-Id=new", &url).unwrap();
        store.set(rotated, &url);

        let cookies: Vec<_> = store.get(&url).iter().map(|c| (c.name().to_owned(), c.value().to_owned())).collect();
        assert_eq!(cookies, [("Tag".to_owned(), "kept".to_owned()), ("Session-Id".to_owned(), "new".to_owned())]);
    }
}
