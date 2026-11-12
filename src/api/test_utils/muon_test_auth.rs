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

use crate::api::connection::{Cookies, ForkSelectorInfo, MuonEnv};
use crate::utils::muon_os::{MuonCookieStore, MyOperatingSystem, TokioExecutor};
use muon::auth::LoginFlow;
use muon::{App, Environment};
use pvpnclient::util::fork_muon_session;
use std::sync::{Arc, RwLock};

#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn get_session_fork_selector(
    app: &str,
    user: &str,
    pass: &str,
    child: &str,
    muon_env: MuonEnv,
) -> ForkSelectorInfo {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(get_session_fork_selector_async(app, user, pass, child, muon_env))
}

pub async fn get_session_fork_selector_async(
    app: &str,
    user: &str,
    pass: &str,
    child: &str,
    muon_env: MuonEnv,
) -> ForkSelectorInfo {
    let app = App::new(app).expect("valid app version");
    let env = Environment::try_from(&muon_env).expect("valid muon env");
    let muon_cookies = Arc::new(RwLock::new(Vec::new()));
    let cookie_store = MuonCookieStore::new(muon_cookies.clone());
    let session = muon::Client::builder(app.clone(), env)
        .with_operating_system(MyOperatingSystem::default(), rand::rng())
        .with_multi_thread_executor(TokioExecutor)
        .without_persistence::<()>()
        .with_cookie_store(cookie_store)
        .build()
        .unwrap()
        .new_session_without_credentials(())
        .await
        .unwrap();

    let session = match session
        .auth()
        .login(user, pass)
        .await
    {
        LoginFlow::Ok(session, _) => session,
        LoginFlow::TwoFactor(_, _) => panic!("unexpected 2FA"),
        LoginFlow::Failed { reason, .. } => panic!("failed to auth {reason:?}"),
    };

    let child_app = App::new(child).expect("child fork should be a valid appversion");
    let selector = fork_muon_session(session, child_app).await
        .expect("fork failed");

    let cookies = Cookies {
        items: muon_cookies.read().unwrap().iter().map(|c| c.into()).collect()
    };

    ForkSelectorInfo { selector, cookies }
}
