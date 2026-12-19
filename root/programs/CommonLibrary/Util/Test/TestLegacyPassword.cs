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
//* クラス名        ：TestLegacyPassword
//* クラス日本語名  ：E2E 専用の、古い形（$2$）のパスワードを持つテスト利用者
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/18  玄人 幸道         新規作成（#575）
//*  2026/12/19  玄人 幸道         雛形の穴埋めの値（[...]）のままの TestUserPWD では、テスト データを撒かない（#567）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
#if NETFX
using MultiPurposeAuthSite.Entity;
#endif
using MultiPurposeAuthSite.Data;
using MultiPurposeAuthSite.Password;

using Touryo.Infrastructure.Public.Security;
using Touryo.Infrastructure.Public.Security.Pwd;

/// <summary>MultiPurposeAuthSite.Util.Test</summary>
namespace MultiPurposeAuthSite.Util.Test
{
    /// <summary>
    /// E2E 専用の、古い形（`$2$`）のパスワードを持つテスト利用者（`legacy_tanaka`。#575）。
    /// </summary>
    /// <remarks>
    /// **#575 で、新しく作るパスワードのハッシュを PBKDF2 にした。** **前に作った `$2$` のハッシュも照合し、通ったら置き換える。**
    /// **E2E は利用者のハッシュを書けない**ので、**この利用者のサインインの度に、ハッシュを `$2$` に戻す**（画面と ROPC）。
    /// 戻した後のサインインが、古い形の照合と置き換えの経路を通る（`RT-575.*`）。
    ///
    /// **種データの流儀は `TestCredentials`（`webauthn_tanaka`）と同じ。**
    /// **`IsDebug` ＋ `TestUserPWD` のときだけ働き**、**本番では何もしない。**
    /// 利用者を作るのは各サイト（`AccountController.TestData`。`UserManager` の呼び方が両版で違う）で、ここはハッシュを戻すだけ。
    /// </remarks>
    public static class TestLegacyPassword
    {
        /// <summary>利用者名（接尾辞の前）</summary>
        public const string UserNameBase = "legacy_tanaka";

        /// <summary>利用者名（接尾辞 `TestUserSuffix` 付き。#260）</summary>
        public static string UserName
        {
            get
            {
                return TestLegacyPassword.UserNameBase + Config.TestUserSuffix;
            }
        }

        /// <summary>この利用者のサインインで、テスト データを撒く配備か</summary>
        /// <param name="userName">サインインに入力された利用者名</param>
        /// <returns>IsDebug ＋ TestUserPWD で、この利用者なら true</returns>
        public static bool Applies(string userName)
        {
            return Config.IsDebug
                && !string.IsNullOrWhiteSpace(Config.TestUserPWD)
                && !PasswordDenyList.IsPlaceholder(Config.TestUserPWD) // 雛形の値のままなら撒かない（#567）
                && userName == TestLegacyPassword.UserName;
        }

        /// <summary>この利用者のサインインなら、パスワードのハッシュを `$2$` に戻す</summary>
        /// <param name="userName">サインインに入力された利用者名</param>
        /// <remarks>**本番（テスト データを撒かない配備）では、何もしない。** 利用者が居なければ何もしない。</remarks>
        public static void ResetOnSignIn(string userName)
        {
            if (!TestLegacyPassword.Applies(userName))
            {
                return;
            }

            ApplicationUser user = CmnUserStore.FindByName(userName);

            if (user == null)
            {
                return;
            }

            user.ReplacePasswordHash(TestLegacyPassword.LegacyHash(Config.TestUserPWD));

            try
            {
                CmnUserStore.Update(user);
            }
            catch (CmnUserStore.ConcurrencyException)
            {
                // 同じ利用者の別の更新に負けたら、戻さない（その回は今の形で照合する）
            }
        }

        /// <summary>#575 の前の形（`$2$`。鍵付きの HMACSHA512・ストレッチ 1000）のハッシュ</summary>
        /// <param name="password">パスワード</param>
        /// <returns>`$2$` の形のハッシュ</returns>
        private static string LegacyHash(string password)
        {
            return "$2$." + GetPasswordHashV2.GetSaltedPassword(
                password, EnumKeyedHashAlgorithm.HMACSHA512, GetPassword.Generate(10, 3), 10, 1000);
        }
    }
}
