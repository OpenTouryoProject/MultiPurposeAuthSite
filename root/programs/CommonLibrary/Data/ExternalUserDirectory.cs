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
//* クラス名        ：ExternalUserDirectory
//* クラス日本語名  ：STS 専用モードの外のストアの実装の決め方（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/20  玄人 幸道         新規（#595）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
#if NETFX
using MultiPurposeAuthSite.Entity;
#else
using MultiPurposeAuthSite;
#endif

using System;

namespace MultiPurposeAuthSite.Data
{
    /// <summary>
    /// STS 専用モードの外のストア（`IExternalUserDirectory`）の実装を、設定から決める（#595）
    /// </summary>
    /// <remarks>
    /// **設定 `ExternalUserDirectoryType` に、実装の型のアセンブリ修飾名を書く**（例：`Contoso.MpasLdap.LdapUserDirectory, Contoso.MpasLdap`）。
    /// **実行の時に読み込んで作る**（レイトバインド）ので、**配備は、実装の DLL をサイトの `bin` に置き、設定を書くだけで差し替えられる**（MPAS のソースは直さない）。
    ///
    /// - **空なら、既定の実装 `AdministratorUserDirectory`**（設定の管理者だけを返す。雛形のテスト用）
    /// - **読めない型・`IExternalUserDirectory` を実装していない型なら、例外で止める**。
    ///   **既定の実装に黙って倒さない**（LDAP のつもりの配備が、テスト用の管理者で動いてしまう）。
    ///   **起動の時に `Validate` を呼び、そこで止める**（両版の起動の処理）
    /// - **プロセスに 1 つを作り、要求をまたいで使う**（実装はスレッドセーフであること）
    /// </remarks>
    public static class ExternalUserDirectory
    {
        /// <summary>作った実装</summary>
        private static readonly Lazy<IExternalUserDirectory> _current =
            new Lazy<IExternalUserDirectory>(() => ExternalUserDirectory.Create(Config.ExternalUserDirectoryType));

        /// <summary>今の実装</summary>
        public static IExternalUserDirectory Current
        {
            get
            {
                return ExternalUserDirectory._current.Value;
            }
        }

        /// <summary>STS 専用モードなら、実装を作れるかを確かめる（作れなければ例外）</summary>
        /// <remarks>**両版の起動の処理から呼ぶ**（最初のサインインまで誤りに気付かない、を避ける）。</remarks>
        public static void Validate()
        {
            if (Util.Sts.OnlySts.STSOnly_P)
            {
                IExternalUserDirectory _ = ExternalUserDirectory.Current;
            }
        }

        /// <summary>STS 専用モード：影の行の利用者のパスワードを、外のストアで確かめる</summary>
        /// <param name="user">影の行（`CmnUserStore` が返したもの）</param>
        /// <param name="password">入力されたパスワード</param>
        /// <returns>合えば true</returns>
        /// <remarks>
        /// **影の行はパスワードのハッシュを持たない**（#595）。**引き直して、外のストアに居なくなった利用者は通さない。**
        /// **呼ぶのは、両版の `UserManager` の `VerifyPasswordAsync` と、ROPC の照合**（`CmnEndpoints.Token`）。
        /// </remarks>
        public static bool CheckPassword(ApplicationUser user, string password)
        {
            if (user == null || string.IsNullOrEmpty(user.Id) || password == null)
            {
                return false;
            }

            IExternalUserDirectory directory = ExternalUserDirectory.Current;
            ExternalUser external = directory.FindById(user.Id);

            return ExternalUser.IsUsable(external)
                && string.Equals(external.Id, user.Id, StringComparison.OrdinalIgnoreCase)
                && directory.CheckPassword(external, password);
        }

        /// <summary>型の名前から、実装を作る</summary>
        /// <param name="typeName">アセンブリ修飾名（空なら既定の実装）</param>
        /// <returns>IExternalUserDirectory</returns>
        /// <remarks>**配備の確かめ（単体テスト）にも使う。** 作れなければ例外（`InvalidOperationException`）。</remarks>
        public static IExternalUserDirectory Create(string typeName)
        {
            if (string.IsNullOrWhiteSpace(typeName))
            {
                return new AdministratorUserDirectory();
            }

            Type type = Type.GetType(typeName.Trim(), throwOnError: false);

            if (type == null)
            {
                throw new InvalidOperationException(
                    "ExternalUserDirectoryType の型を読み込めません（" + typeName + "）。"
                    + "アセンブリ修飾名と、DLL がサイトの bin に在るかを確かめてください（#595）。");
            }

            if (!typeof(IExternalUserDirectory).IsAssignableFrom(type) || type.IsAbstract)
            {
                throw new InvalidOperationException(
                    "ExternalUserDirectoryType の型が IExternalUserDirectory を実装していません（" + typeName + "）。");
            }

            return (IExternalUserDirectory)Activator.CreateInstance(type);
        }
    }
}
