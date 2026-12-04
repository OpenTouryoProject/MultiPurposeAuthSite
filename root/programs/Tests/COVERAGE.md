# COVERAGE.md — E2E のカバレッジ

対象：E2E が叩く 2 つのサイト（net10.0 版・net48 版）と共通ライブラリ。

**`COVERAGE:BEGIN` から `COVERAGE:END` の間は手で直さない。** [`CoverageReport.ps1`](../../CoverageReport.ps1) が書く。
測り方は [`14_TESTING.md`](../../14_TESTING.md) 1 節「カバレッジを測る」。

> **カバレッジは判定に使わない。** どこを書き足すかを選ぶための指針である（[`QUALITY.md`](../../../QUALITY.md) 6 節）。
> **通ったことは、確かめたことを意味しない。** 行を通っても、結果を検証しているとは限らない。

## 更新のしかた

```powershell
cd root
.\2_RunAllTests.ps1 -Launch -Coverage
.\CoverageReport.ps1 -Update     # 全件成功した通しの結果にだけ使う
```

- **CI では測らない。** DB・コンテナが要るので、手元で測る
- **コミットするかは人が決める**

## 読み方

- **両版の和**：どちらかの版で 1 回でも通った行。`CommonLibrary` は両版が使う
- **ストアは `mem`。** `Data` の 3 方言の SQL は、この値には入らない
- **E2E で動かせない所は、測っても上がらない。** 外部のプロバイダの戻りの経路、片方の版だけの機能などである。
  下の一覧には、そうしたメソッドも含まれる
- **一覧は、単体テストを足す Issue の入力である。** 届いていないことを示すだけで、不具合を示すものではない

## 一覧の仕分け（#324。2026/11/02）

下の一覧を、どう扱うかで分けた。**DB のストア（`sql`・`ora`・`npg`）でも通しを測り、`mem` だけでは届かない分を分けた。**
DB の通しには、ストアに固有の失敗が含まれる（#327・#328。ほかに断続的な失敗。#325）ので、**下の一覧の値は、全件成功の通しではない DB の分を含まない**。

| 扱い | 対象 | 理由 |
|---|---|---|
| **DB で届いている** | `Extensions.Sts` の 40 個・230 行（`Saml2OAuth2DataProvider`・`SoftwareStatementIssuerProvider`・`DPoPProofProvider` の列の組み立て、`ConsentProvider.Value`、`SessionClientProvider.Value`、`DeviceAuthZProvider.ThrottlePolling`） | `mem` の測定に入らないだけ |
| **単体テストを足した** | `StoredCredential.FromRegistered`、`CmnDPoP.CurrentNonce`・`NonceOfSlot`・`CurrentSlot`、`WebAuthnHelper.AuthenticatorAssertion`、`DataProvider.Update`・`GetUserByCredential`、`Entry.JwkFromCer`・`CreateJwsFromCer`・`get_CerFilePath`、`CmnAccessToken.SelectJwsFromCertificate`（`VerifySignature` から） | 外部が要らない。アサーションは本物の ES256 の鍵で、証明書は使い捨てのものを作って確かめる |
| **E2E を足した**（`RT-324.1`〜`.7`） | `RolesAdminController.Edit`、`ManageController.RemoveUnstructuredData`、`UsersAdminController.Details`・`List`、`HomeController` の `Implicit`・`Implicit_OIDC1`・`Implicit_OIDC2`・`Hybrid_OIDC1`〜`3`・`PKCE_Plain`・`ClientCredentialsFlow`・`JWTBearerTokenFlow`・`AuthorizationCodeFAPI1`・`AuthorizationCodeFAPI1_OIDC`・`AssembleFAPI1Starter` | サイトの画面で動かせる |
| **テストしない** | `ManageController.SetPassword` | パスワードの無い利用者が要る。外部ログインで作るので、上流のプロバイダが要る |
| **テストしない** | `CmnSaml2Response.OrNone` | 表示の文面だけで、判定に関わらない（`IsValid` だけで判断する）。`SAML2VerifyResult` を外から作れない |
| **テストしない** | 外部ログインの戻り（`ExternalLogin*`・`RemoveLogin`・`ManageLogins`）、電話番号（`AddPhoneNumber`・`VerifyPhoneNumber`・`RemovePhoneNumber`）、`IdFederationJwks`・`IdFederationSaml2Metadata` の取得 | 上流のプロバイダや SMS が要る |
| **テストしない** | `get_*` の委譲、`PingController`、`ErrorController`、`ValuesController` | 判断を持たない。外れても認証に関わらない |

<!-- COVERAGE:BEGIN -->

| 名前空間 | リスク | net10.0 版 | net48 版 | 両版の和 |
|---|---|---:|---:|---:|
| TokenProviders | 高 | 79.3%（3,022 / 3,811） | 77.2%（2,940 / 3,809） | 79.3%（3,025 / 3,814） |
| Extensions.Sts | 高 | 63.3%（3,329 / 5,259） | 63.0%（3,298 / 5,234） | 63.4%（3,337 / 5,267） |
| SamlProviders | 高 | 77.7%（292 / 376） | 77.7%（292 / 376） | 77.7%（293 / 377） |
| Controllers | 高 | 77.4%（4,918 / 6,354） | 75.8%（4,473 / 5,902） | 76.6%（9,391 / 12,256） |
| Extensions.FIDO | 高 | 52.7%（237 / 450） | — | 52.7%（237 / 450） |
| Util.Sts・Util.IdP | 中〜高 | 73.5%（1,873 / 2,549） | 71.9%（1,849 / 2,572） | 73.1%（1,900 / 2,599） |
| Password | 中〜高 | 66.0%（31 / 47） | 45.7%（32 / 70） | 45.7%（32 / 70） |
| Data | 中〜高 | 40.9%（1,076 / 2,631） | 40.0%（777 / 1,943） | 43.6%（1,251 / 2,871） |
| Manager・Co | 中 | 71.5%（816 / 1,141） | 72.9%（946 / 1,297） | 74.6%（989 / 1,325） |
| Network・Notifications・Entity・ViewModels・Log | 中〜低 | 64.4%（372 / 578） | 62.9%（368 / 585） | 63.0%（383 / 608） |
| その他（表に無いもの） | 中〜低 | 80.7%（520 / 644） | 87.2%（492 / 564） | 83.8%（1,012 / 1,208） |
| **計（Util.Test を除く）** | | 69.2%（16,486 / 23,840） | 69.2%（15,467 / 22,352） | 70.8%（21,850 / 30,845） |
| Util.Test（足場） | 低 | 91.6%（1,426 / 1,557） | 87.6%（830 / 948） | 92.9%（1,447 / 1,557） |

### リスク「高」で、どちらの版でも 1 行も通らなかったメソッド

#### TokenProviders（9 個・53 行）

| メソッド | 行 | ファイル |
|---|---:|---|
| `SigningKeys.LegacyCerFilePathKeysStillUsed` | 13 | `CommonLibrary/TokenProviders/SigningKeys.cs` |
| `CmnAccessToken.JktOfPayload` | 12 | `CommonLibrary/TokenProviders/CmnAccessToken.Binding.cs` |
| `Entry.JwkFromCer` | 10 | `CommonLibrary/TokenProviders/SigningKeys.cs` |
| `CmnEndpoints.CheckDPoPJktOfRefreshToken` | 5 | `CommonLibrary/TokenProviders/CmnEndpoints.TokenIssuance.cs` |
| `CmnAccessToken.SelectJwsFromCertificate` | 4 | `CommonLibrary/TokenProviders/CmnAccessToken.cs` |
| `Entry.get_UsesLegacyCerFilePathKey` | 4 | `CommonLibrary/TokenProviders/SigningKeys.cs` |
| `Entry.CreateJwsFromCer` | 3 | `CommonLibrary/TokenProviders/SigningKeys.cs` |
| `Entry.get_CerFilePathKey` | 1 | `CommonLibrary/TokenProviders/SigningKeys.cs` |
| `Entry.get_LegacyCerFilePathKey` | 1 | `CommonLibrary/TokenProviders/SigningKeys.cs` |

#### Extensions.Sts（30 個・253 行）

| メソッド | 行 | ファイル |
|---|---:|---|
| `Saml2OAuth2DataProvider.ToParameters` | 45 | `CommonLibrary/Extensions/Sts/Saml2OAuth2DataProvider.cs` |
| `SoftwareStatementIssuerProvider.ToParameters` | 19 | `CommonLibrary/Extensions/Sts/SoftwareStatementIssuerProvider.cs` |
| `Saml2OAuth2DataProvider.SetList` | 17 | `CommonLibrary/Extensions/Sts/Saml2OAuth2DataProvider.cs` |
| `SoftwareStatementIssuerProvider.SetList` | 17 | `CommonLibrary/Extensions/Sts/SoftwareStatementIssuerProvider.cs` |
| `DPoPProofProvider.Exists` | 11 | `CommonLibrary/Extensions/Sts/DPoPProofProvider.cs` |
| `SoftwareStatementIssuerProvider.ColumnList` | 10 | `CommonLibrary/Extensions/Sts/SoftwareStatementIssuerProvider.cs` |
| `Saml2OAuth2DataProvider.AddFlag` | 9 | `CommonLibrary/Extensions/Sts/Saml2OAuth2DataProvider.cs` |
| `SoftwareStatementIssuerProvider.InsertColumnList` | 9 | `CommonLibrary/Extensions/Sts/SoftwareStatementIssuerProvider.cs` |
| `CmnDPoP.NonceOfSlot` | 7 | `CommonLibrary/Extensions/Sts/CmnDPoP.cs` |
| `DPoPProofProvider.CreatedDateColumn` | 7 | `CommonLibrary/Extensions/Sts/DPoPProofProvider.cs` |
| `DPoPProofProvider.ProofIdColumn` | 7 | `CommonLibrary/Extensions/Sts/DPoPProofProvider.cs` |
| `DPoPProofProvider.TableName` | 7 | `CommonLibrary/Extensions/Sts/DPoPProofProvider.cs` |
| `Saml2OAuth2DataProvider.ColumnList` | 7 | `CommonLibrary/Extensions/Sts/Saml2OAuth2DataProvider.cs` |
| `ConsentProvider.Value` | 6 | `CommonLibrary/Extensions/Sts/ConsentProvider.cs` |
| `Saml2OAuth2DataProvider.OrderByClientID` | 6 | `CommonLibrary/Extensions/Sts/Saml2OAuth2DataProvider.cs` |
| `Saml2OAuth2DataProvider.TableName` | 6 | `CommonLibrary/Extensions/Sts/Saml2OAuth2DataProvider.cs` |
| `Saml2OAuth2DataProvider.WhereClientID` | 6 | `CommonLibrary/Extensions/Sts/Saml2OAuth2DataProvider.cs` |
| `Saml2OAuth2DataProvider.WhereOwnerUserId` | 6 | `CommonLibrary/Extensions/Sts/Saml2OAuth2DataProvider.cs` |
| `SessionClientProvider.Value` | 6 | `CommonLibrary/Extensions/Sts/SessionClientProvider.cs` |
| `SoftwareStatementIssuerProvider.TableName` | 6 | `CommonLibrary/Extensions/Sts/SoftwareStatementIssuerProvider.cs` |
| `SoftwareStatementIssuerProvider.WhereIssuerKey` | 6 | `CommonLibrary/Extensions/Sts/SoftwareStatementIssuerProvider.cs` |
| `CmnDPoP.CurrentSlot` | 4 | `CommonLibrary/Extensions/Sts/CmnDPoP.cs` |
| `DPoPProofProvider.ColumnList` | 4 | `CommonLibrary/Extensions/Sts/DPoPProofProvider.cs` |
| `DPoPProofProvider.ParameterList` | 4 | `CommonLibrary/Extensions/Sts/DPoPProofProvider.cs` |
| `DeviceAuthZProvider.ThrottlePolling` | 4 | `CommonLibrary/Extensions/Sts/DeviceAuthZProvider.cs` |
| `Saml2OAuth2DataProvider.ParameterList` | 4 | `CommonLibrary/Extensions/Sts/Saml2OAuth2DataProvider.cs` |
| `SoftwareStatementIssuerProvider.ParameterList` | 4 | `CommonLibrary/Extensions/Sts/SoftwareStatementIssuerProvider.cs` |
| `CmnDPoP.CurrentNonce` | 3 | `CommonLibrary/Extensions/Sts/CmnDPoP.cs` |
| `DPoPProofProvider.Prefix` | 3 | `CommonLibrary/Extensions/Sts/DPoPProofProvider.cs` |
| `OutboundUrlPolicy.IsInternalOrLoopbackV4` | 3 | `CommonLibrary/Extensions/Sts/OutboundUrlPolicy.cs` |

#### SamlProviders（1 個・16 行）

| メソッド | 行 | ファイル |
|---|---:|---|
| `IdFederationSaml2Metadata.GetSigningKeyAsync` | 16 | `CommonLibrary/SamlProviders/IdFederationSaml2Metadata.cs` |

#### Controllers（64 個・1045 行）

| メソッド | 行 | ファイル |
|---|---:|---|
| `ManageController.ExternalLoginCallback` | 74 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.ExternalLogin.cs` |
| `ManageController.ExternalLoginCallback` | 71 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.ExternalLogin.cs` |
| `ErrorController.Index` | 70 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ErrorController.cs` |
| `ManageController.AddPhoneNumber` | 50 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.TwoFactor.cs` |
| `ManageController.EmailConfirmation` | 48 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.Account.cs` |
| `ManageController.EmailConfirmation` | 48 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.Account.cs` |
| `ManageController.RemoveLogin` | 46 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.ExternalLogin.cs` |
| `ManageController.RemoveLogin` | 45 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.ExternalLogin.cs` |
| `ManageController.AddPhoneNumber` | 44 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.TwoFactor.cs` |
| `ManageController.ManageLogins` | 37 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.ExternalLogin.cs` |
| `ManageController.ManageLogins` | 37 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.ExternalLogin.cs` |
| `ManageController.VerifyPhoneNumber` | 33 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.TwoFactor.cs` |
| `ManageController.VerifyPhoneNumber` | 32 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.TwoFactor.cs` |
| `ManageController.SetPassword` | 29 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.Account.cs` |
| `ManageController.SetPassword` | 29 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.Account.cs` |
| `ManageController.RemovePhoneNumber` | 23 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.TwoFactor.cs` |
| `ErrorController.Index` | 23 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ErrorController.cs` |
| `ManageController.RemovePhoneNumber` | 23 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.TwoFactor.cs` |
| `OAuth2ResourceServerController.TestHybridFlow` | 19 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/OAuth2ResourceServerController.cs` |
| `OAuth2ResourceServerController.TestHybridFlow` | 19 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/OAuth2ResourceServerController.cs` |
| `ManageController.ExternalLogin` | 17 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.ExternalLogin.cs` |
| `ManageController.ExternalLogin` | 15 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.ExternalLogin.cs` |
| `ManageController.SendChangeCompletedEmail` | 15 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.Helper.cs` |
| `ManageController.SendChangeCompletedEmail` | 15 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.Helper.cs` |
| `ManageController.ManageTwoFactorAuthenticator` | 15 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.TwoFactor.cs` |
| `ManageController.ReplaceClaimAsync` | 11 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.Helper.cs` |
| `ManageController.ReplaceClaimAsync` | 11 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.Helper.cs` |
| `AccountController.LogExternalLoginClaimsMissing` | 9 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/AccountController.ExternalLogin.cs` |
| `AccountController.LogExternalLoginClaimsMissing` | 9 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/AccountController.ExternalLogin.cs` |
| `AccountController.ExternalSignInFailed` | 6 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/AccountController.ExternalLogin.cs` |
| `AccountController.LogExternalLoginUserFailed` | 6 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/AccountController.ExternalLogin.cs` |
| `ManageController.AddErrors` | 6 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.Helper.cs` |
| `AccountController.ExternalSignInFailed` | 6 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/AccountController.ExternalLogin.cs` |
| `AccountController.LogExternalLoginUserFailed` | 6 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/AccountController.ExternalLogin.cs` |
| `ManageController.AddErrors` | 6 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.Helper.cs` |
| `ValuesController.Get` | 6 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ValuesController.cs` |
| `PositionData..ctor` | 5 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ErrorController.cs` |
| `ManageController.get_SessionCookieName` | 4 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.cs` |
| `AccountController.SendRegisterCompletedEmail` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/AccountController.Helper.cs` |
| `PositionData.get_key` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ErrorController.cs` |
| `PositionData.get_value` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ErrorController.cs` |
| `HomeController.Scroll` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/HomeController.cs` |
| `HomeController.get_AuthenticationManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/HomeController.cs` |
| `HomeController.get_RoleManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/HomeController.cs` |
| `HomeController.get_SignInManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/HomeController.cs` |
| `ManageController.get_RoleManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ManageController.cs` |
| `OAuth2EndpointController.get_RoleManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/OAuth2EndpointController.cs` |
| `OAuth2ResourceServerController.get_RoleManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/OAuth2ResourceServerController.cs` |
| `OAuth2ResourceServerController.get_UserManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/OAuth2ResourceServerController.cs` |
| `PingController.Index` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/PingController.cs` |
| `RolesAdminController.get_AuthenticationManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/RolesAdminController.cs` |
| `RolesAdminController.get_SignInManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/RolesAdminController.cs` |
| `UsersAdminController.get_AuthenticationManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/UsersAdminController.cs` |
| `UsersAdminController.get_SignInManager` | 3 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/UsersAdminController.cs` |
| `AccountController.SendRegisterCompletedEmail` | 3 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/AccountController.Helper.cs` |
| `AccountController.get_SmsSender` | 3 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/AccountController.cs` |
| `HomeController.Scroll` | 3 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/HomeController.cs` |
| `ManageController.get_RoleManager` | 3 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.cs` |
| `ManageController.get_SmsSender` | 3 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/ManageController.cs` |
| `OAuth2EndpointController.get_RoleManager` | 3 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/OAuth2EndpointController.cs` |
| `OAuth2ResourceServerController.get_RoleManager` | 3 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/OAuth2ResourceServerController.cs` |
| `OAuth2ResourceServerController.get_UserManager` | 3 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/OAuth2ResourceServerController.cs` |
| `PingController.Index` | 3 | `MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/Controllers/PingController.cs` |
| `ErrorController..ctor` | 2 | `MultiPurposeAuthSite/MultiPurposeAuthSite/Controllers/ErrorController.cs` |

#### Extensions.FIDO（4 個・97 行）

| メソッド | 行 | ファイル |
|---|---:|---|
| `DataProvider.Update` | 28 | `CommonLibrary/Extensions/FIDO/DataProvider.cs` |
| `WebAuthnHelper.AuthenticatorAssertion` | 28 | `CommonLibrary/Extensions/FIDO/WebAuthnHelper.cs` |
| `StoredCredential.FromRegistered` | 24 | `CommonLibrary/Extensions/FIDO/StoredCredential.cs` |
| `DataProvider.GetUserByCredential` | 17 | `CommonLibrary/Extensions/FIDO/DataProvider.cs` |


<!-- COVERAGE:END -->
