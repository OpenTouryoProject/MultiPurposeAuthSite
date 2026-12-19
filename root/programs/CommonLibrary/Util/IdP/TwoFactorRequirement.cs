//**********************************************************************************
//* Copyright (C) 2026 Hitachi Solutions,Ltd.
//**********************************************************************************

#region Apache License
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
#endregion

//**********************************************************************************
//* クラス名        ：TwoFactorRequirement
//* クラス日本語名  ：2FA を求める利用者の判定（RequireTwoFactorFor）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（#569）
//**********************************************************************************

using MultiPurposeAuthSite.Co;

using System;
using System.Collections.Generic;
using System.Linq;

/// <summary>MultiPurposeAuthSite.Util.IdP</summary>
namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>
    /// **2FA を求める利用者の判定**（`Config.RequireTwoFactorFor`。#569。OWASP ASVS 5.0.0 6.3.3）。
    /// </summary>
    /// <remarks>
    /// - **画面**：求められた利用者が 2FA を有効にしていなければ、**2FA を有効にするまで、管理画面の 2FA の設定と
    ///   サインアウトのほかへ進めない**（両版のグローバルなフィルタ `TwoFactorEnrollmentFilter`）。
    ///   **認可エンドポイント（`/Account/OAuth2Authorize`）・SAML2 の IdP の口も止める**（パスワードだけのセッションで、RP へ認可を出さない）。
    /// - **パスキー（WebAuthn）でサインインしたセッションは、多要素として扱う**（利用者の確認が必須の、持ち物の要素。#561）。
    ///   **印はチケットのプロパティに置く**（<see cref="SignedInWithKey"/>。クレームは SecurityStamp の確かめで作り直され、消える）。
    /// - **ROPC は、求められた利用者を断る**（2FA を行えない）。
    /// - **管理画面の属性の編集・2FA の編集を閉じた配備（`EnableEditingOfUserAttribute`・`CanEdit2FA` が false。STS だけの配備を含む）では効かない**
    ///   （2FA を有効にする画面が無く、求めると誰も先へ進めなくなる）。
    /// - **net10.0・net48 のどちらの部品の型にも依らない**（呼び出しは両版のフィルタ・サインイン）。
    /// </remarks>
    public static class TwoFactorRequirement
    {
        /// <summary>チケットのプロパティの、サインインに使った要素の項目の名前</summary>
        public const string SignedInWithKey = ".mpas.signed_in_with";

        /// <summary>パスキー（WebAuthn）でサインインした印の値</summary>
        public const string Passkey = "webauthn";

        /// <summary>
        /// 求められた利用者が、2FA を有効にするまでの間に使える画面（コントローラ・アクション）。
        /// </summary>
        /// <remarks>
        /// **許すものだけを挙げる**（**コントローラごと許さない** — 認可エンドポイントは `AccountController` に在る）。
        /// </remarks>
        private static readonly HashSet<string> AllowedWhileEnrolling = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            // サインイン・サインアウト
            "Account/Login",
            "Account/Logout",
            // 2FA の設定（メール・SMS・認証アプリ）と、パスキーの登録
            "Manage/Index",
            "Manage/EnableTwoFactorAuthentication",
            "Manage/AddPhoneNumber",
            "Manage/VerifyPhoneNumber",
            "Manage/ManageTwoFactorAuthenticator",
            "Manage/EnableTwoFactorAuthenticator",
            "Manage/ResetTwoFactorAuthenticator",
            "Manage/GenerateTwoFactorAuthenticatorRecoveryCodes",
            "Manage/ShowTwoFactorAuthenticatorRecoveryCodes",
            "Manage/AddWebAuthnData",
        };

        /// <summary>この配備で、2FA を求めるか（設定が none でなく、2FA を有効にする画面が使える）</summary>
        public static bool IsEffective
        {
            get
            {
                return Config.RequireTwoFactorFor != TwoFactorRequirementScope.None
                    && Config.EnableEditingOfUserAttribute
                    && Config.CanEdit2FA;
            }
        }

        /// <summary>この利用者に、2FA を求めるか</summary>
        /// <param name="roles">利用者のロール</param>
        /// <returns>求めるなら true</returns>
        public static bool AppliesTo(IEnumerable<string> roles)
        {
            if (!TwoFactorRequirement.IsEffective)
            {
                return false;
            }

            if (Config.RequireTwoFactorFor == TwoFactorRequirementScope.Admin)
            {
                return (roles ?? Enumerable.Empty<string>()).Any(
                    x => x == Const.Role_SystemAdmin || x == Const.Role_Admin);
            }

            return true;
        }

        /// <summary>求められた利用者が、その画面を使えるか（2FA を有効にするまでの間）</summary>
        /// <param name="controller">コントローラの名前（`Controller` を除く）</param>
        /// <param name="action">アクションの名前</param>
        /// <returns>使えるなら true</returns>
        public static bool IsAllowedWhileEnrolling(string controller, string action)
        {
            if (string.Equals(controller, "Error", StringComparison.OrdinalIgnoreCase))
            {
                return true; // エラー画面
            }

            return TwoFactorRequirement.AllowedWhileEnrolling.Contains((controller ?? "") + "/" + (action ?? ""));
        }

        /// <summary>このセッションは、求めを満たしているか</summary>
        /// <param name="twoFactorEnabled">利用者が 2FA を有効にしているか</param>
        /// <param name="ticketItems">認証のチケットのプロパティの項目</param>
        /// <returns>満たしているなら true</returns>
        /// <remarks>
        /// **2FA を有効にした利用者は、パスワードのサインインで 2FA を通る**（ID 連携・外部ログインも。#562）。
        /// **パスキーでサインインしたセッションは、それだけで満たす。**
        /// </remarks>
        public static bool IsSatisfied(bool twoFactorEnabled, IDictionary<string, string> ticketItems)
        {
            return twoFactorEnabled || TwoFactorRequirement.IsSignedInWithPasskey(ticketItems);
        }

        /// <summary>パスキーでサインインしたセッションか</summary>
        /// <param name="ticketItems">認証のチケットのプロパティの項目</param>
        /// <returns>パスキーなら true</returns>
        public static bool IsSignedInWithPasskey(IDictionary<string, string> ticketItems)
        {
            string value = null;

            return ticketItems != null
                && ticketItems.TryGetValue(TwoFactorRequirement.SignedInWithKey, out value)
                && value == TwoFactorRequirement.Passkey;
        }
    }
}
