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
//* クラス名        ：IExternalUserDirectory
//* クラス日本語名  ：STS 専用モードの外のストアへの差し込み口（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/20  玄人 幸道         新規（#595）
//*  2026/12/31  玄人 幸道         CheckPassword に、空のパスワードの扱いを書いた（#641）
//**********************************************************************************

using System;

namespace MultiPurposeAuthSite.Data
{
    /// <summary>
    /// STS 専用モードで、利用者を引く外のストア（LDAP など）への差し込み口（#595）
    /// </summary>
    /// <remarks>
    /// **STS 専用モード**（`EnableSignupProcess`・`EnableEditingOfUserAttribute`・`EnableAdministrationOfUsersAndRoles` を 3 つとも false。`Util/Sts/OnlySts`）は、
    /// **利用者の情報のストアを、LDAP などの外のストアに切り替えて運用する**ためのモードである。
    ///
    /// - **外のストアが受け持つのは、利用者が居るか・属性（利用者名・メアド）・パスワードの確かめだけ**（読むだけ。MPAS からは書かない）
    /// - **MPAS の状態**（失敗の数え・ロックアウト・SecurityStamp・2FA・外部ログイン・ロール・クレーム）は、
    ///   **MPAS の `Users` の行（影の行）と子の表に書く**（`CmnUserStore` が、初めて引いたときに作る。ジャストインタイムのプロビジョニング）
    /// - **実装は、設定 `ExternalUserDirectoryType` に型のアセンブリ修飾名を書いて差し替える**（レイトバインド。`ExternalUserDirectory`）。
    ///   **空なら、既定の実装 `AdministratorUserDirectory`**（設定の管理者だけを返す。雛形のテスト用）
    /// - **実装は、スレッドセーフであること**（プロセスに 1 つを作り、要求をまたいで使う）
    /// - **引数（Id・利用者名・メアド・パスワード）は、外から来た値である**（サインインの画面の入力、トークンの `sub` など）。
    ///   **LDAP のフィルタ・DN などに埋め込むなら、エスケープする**（RFC 4515 §3・RFC 4514 §2.4）。**パラメタにできる問い合わせなら、パラメタにする。**
    ///   MPAS は、呼ぶ前に、空の値と長すぎる値（Id は 38 文字、利用者名・メアドは 256 文字を超えるもの）を「居ない」として落とす（`CmnUserStore`）
    /// </remarks>
    public interface IExternalUserDirectory
    {
        /// <summary>識別子で引く</summary>
        /// <param name="id">識別子（`ExternalUser.Id`。MPAS の `Users.Id` と同じ値）</param>
        /// <returns>利用者。居なければ null</returns>
        ExternalUser FindById(string id);

        /// <summary>利用者名で引く</summary>
        /// <param name="userName">利用者名（**大文字小文字を区別せずに引く**こと。net10.0 は正規化（大文字）した値が来る）</param>
        /// <returns>利用者。居なければ null</returns>
        ExternalUser FindByName(string userName);

        /// <summary>メアドで引く</summary>
        /// <param name="email">メアド（**大文字小文字を区別せずに引く**こと。net10.0 は正規化（大文字）した値が来る）</param>
        /// <returns>利用者。居なければ null</returns>
        ExternalUser FindByEmail(string email);

        /// <summary>パスワードを確かめる</summary>
        /// <param name="user">引いた利用者</param>
        /// <param name="password">入力されたパスワード</param>
        /// <returns>合えば true</returns>
        /// <remarks>
        /// **MPAS はパスワードのハッシュを持たない**（影の行の `PasswordHash` は空）。LDAP なら bind で確かめる。
        /// **空のパスワードでは、MPAS は呼ばない**（#641。LDAP の simple bind は、空のパスワードを認証なしの bind として通すサーバがある。RFC 4513 §5.1.2）。
        /// **実装でも、空のパスワードは bind せずに false を返すこと**（ほかの口から呼ばれても通さない）。
        /// **失敗の数えとロックアウトは MPAS が行う**（ここでは数えなくてよい）。
        /// </remarks>
        bool CheckPassword(ExternalUser user, string password);
    }

    /// <summary>外のストアの利用者（#595）</summary>
    /// <remarks>
    /// **`Id` は MPAS の `Users.Id` にそのまま使う**（`sub` のもとになる）。**変わらない値**（LDAP の `entryUUID`・AD の `objectGUID` など）にする。
    /// **空・38 文字を超える `Id`、空・256 文字を超える `UserName`・`Email` は受けない**（`IsUsable`。サインインさせない）。
    /// **`UserName`・`Email` は、MPAS の `Users` でも一意**（影の行の制約）なので、外のストアでも一意であること。
    /// </remarks>
    public sealed class ExternalUser
    {
        /// <summary>`Users.Id` の幅（3 方言とも 38 文字）</summary>
        public const int MaxLengthOfId = 38;

        /// <summary>`Users.UserName`・`Users.Email` の幅（3 方言とも 256 文字）</summary>
        public const int MaxLengthOfName = 256;

        /// <summary>識別子（変わらない値。`Users.Id` になる）</summary>
        public string Id { get; set; }

        /// <summary>利用者名</summary>
        public string UserName { get; set; }

        /// <summary>メアド</summary>
        public string Email { get; set; }

        /// <summary>メアドを確かめてあるか</summary>
        public bool EmailConfirmed { get; set; }

        /// <summary>MPAS の利用者として使えるか</summary>
        /// <param name="user">外のストアの利用者</param>
        /// <returns>使えれば true</returns>
        public static bool IsUsable(ExternalUser user)
        {
            return user != null
                && !string.IsNullOrEmpty(user.Id)
                && user.Id.Length <= ExternalUser.MaxLengthOfId
                && !string.IsNullOrEmpty(user.UserName)
                && !string.IsNullOrEmpty(user.Email)
                && user.UserName.Length <= ExternalUser.MaxLengthOfName
                && user.Email.Length <= ExternalUser.MaxLengthOfName;
        }
    }
}
