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
//* クラス名        ：PasswordDenyList
//* クラス日本語名  ：使わせないパスワード（よく使われる・文脈に固有の語）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/19  玄人 幸道         新規（よく使われるパスワード（NCSC の上位 10 万件）と文脈に固有の語を、登録・変更・リセットで断る。ASVS 5.0.0 6.2.4・6.2.11・6.2.12。#567）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Log;

#if !NETFX
using System.Threading.Tasks;
using Microsoft.AspNetCore.Identity;
#endif

namespace MultiPurposeAuthSite.Password
{
    /// <summary>使わせないパスワード（#567）</summary>
    /// <remarks>
    /// **利用者が決めるパスワード（登録・変更・追加・リセット、管理者・テスト利用者の作成）を、次のどれかに当たれば断る。**
    ///
    /// - **よく使われるパスワード**（ASVS 5.0.0 6.2.4。L1）：同梱の `CommonPasswords.txt` と、**パスワードの全体を、大文字・小文字を区別せずに**照らす
    /// - **配備が足す一覧**（設定 `PasswordDenyListFilePath`。1 行 1 件の UTF-8）：漏えいしたパスワードの一覧などを置ける（6.2.12。L2。**外部の API には送らない**。人の判断）
    /// - **文脈に固有の語**（6.1.2・6.2.11。L2）：設定 `PasswordContextWords`（`,` 区切り）の語と、その利用者の利用者名・メアドの `@` の前を、**含むパスワード**（大文字・小文字を区別しない）。
    ///   **4 文字に満たない語は使わない**（短い語は、無関係なパスワードまで断るため）
    ///
    /// **同梱の一覧の出典**：英国 NCSC が 2019/04/21 に公開した `PwnedPasswordTop100k.txt`（Troy Hunt の Pwned Passwords の上位 10 万件。
    /// 元の URL は今は無いので、Internet Archive の 2019/04/22 の写しから取った。**原本のバイト列のまま**（SHA-1 は Internet Archive の索引の値と一致）。
    /// Contains public sector information licensed under the Open Government Licence v3.0。`CommonPasswords.NOTICE.md`）。
    ///
    /// **一覧は最初に使うときに 1 回だけ読む**（配備が足すファイルを置き換えたら、サイトを起動し直す）。
    /// **配備が足すファイルを読めなければ、ログに書き、同梱の一覧だけで続ける**（サインアップなどを 500 にしない）。
    /// </remarks>
    public static class PasswordDenyList
    {
        /// <summary>断る理由</summary>
        public enum Reason
        {
            /// <summary>当たらない</summary>
            None,
            /// <summary>よく使われる（または配備が足した一覧に在る）パスワード</summary>
            Common,
            /// <summary>文脈に固有の語を含む</summary>
            ContextWord
        }

        /// <summary>同梱の一覧の、埋め込みリソースの名前（両版の csproj の LogicalName）</summary>
        public const string ResourceName = "MultiPurposeAuthSite.Password.CommonPasswords.txt";

        /// <summary>文脈に固有の語の、最も短い長さ</summary>
        public const int MinContextWordLength = 4;

        /// <summary>IdentityError の Code（よく使われるパスワード）</summary>
        public const string CommonCode = "PasswordInDenyList";

        /// <summary>IdentityError の Code（文脈に固有の語）</summary>
        public const string ContextWordCode = "PasswordHasContextWord";

        /// <summary>同梱の一覧と配備が足した一覧（最初に使うときに 1 回だけ読む）</summary>
        private static readonly Lazy<HashSet<string>> Denied = new Lazy<HashSet<string>>(
            () => PasswordDenyList.Load(Config.PasswordDenyListFilePath),
            LazyThreadSafetyMode.ExecutionAndPublication);

        /// <summary>照らす（設定を読む）</summary>
        /// <param name="password">パスワード</param>
        /// <param name="userName">利用者名（無ければ null）</param>
        /// <param name="email">メアド（無ければ null）</param>
        /// <returns>断る理由（当たらなければ None）</returns>
        public static Reason Check(string password, string userName, string email)
        {
            return PasswordDenyList.Check(
                password, userName, email, PasswordDenyList.Denied.Value, Config.PasswordContextWords);
        }

        /// <summary>照らす</summary>
        /// <param name="password">パスワード</param>
        /// <param name="userName">利用者名（無ければ null）</param>
        /// <param name="email">メアド（無ければ null）</param>
        /// <param name="denied">一覧（大文字・小文字を区別しない比べ方の HashSet）</param>
        /// <param name="contextWordsSetting">設定 `PasswordContextWords` の値（無ければ null）</param>
        /// <returns>断る理由（当たらなければ None）</returns>
        public static Reason Check(
            string password, string userName, string email,
            HashSet<string> denied, string contextWordsSetting)
        {
            //  **空のパスワードは、長さの規則が断る**
            if (string.IsNullOrEmpty(password))
            {
                return Reason.None;
            }

            if (denied.Contains(password))
            {
                return Reason.Common;
            }

            foreach (string word in PasswordDenyList.ContextWords(userName, email, contextWordsSetting))
            {
                if (password.IndexOf(word, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return Reason.ContextWord;
                }
            }

            return Reason.None;
        }

        /// <summary>雛形の穴埋めの値（`[...]`）のままか</summary>
        /// <param name="password">設定のパスワード（`AdministratorPWD`・`TestUserPWD`）</param>
        /// <returns>`[` で始まり `]` で終わるなら true</returns>
        /// <remarks>
        /// **文字の組み合わせの規則を雛形で外した（#567）ので、雛形の値（`[Please fill in this input item.]` など）が、長さだけでパスワードの規則に通る。**
        /// 雛形は公開されているので、その値で管理者・テスト利用者を作らない（呼ぶ側で作らずにログに書く）。
        /// </remarks>
        public static bool IsPlaceholder(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                return false;
            }

            string trimmed = password.Trim();
            return trimmed.StartsWith("[", StringComparison.Ordinal)
                && trimmed.EndsWith("]", StringComparison.Ordinal);
        }

        /// <summary>文脈に固有の語</summary>
        /// <param name="userName">利用者名（無ければ null）</param>
        /// <param name="email">メアド（無ければ null）</param>
        /// <param name="contextWordsSetting">設定 `PasswordContextWords` の値（無ければ null）</param>
        /// <returns>4 文字以上の語（設定の語・利用者名・メアドの @ の前）</returns>
        public static IEnumerable<string> ContextWords(string userName, string email, string contextWordsSetting)
        {
            List<string> words = new List<string>();

            if (!string.IsNullOrEmpty(contextWordsSetting))
            {
                words.AddRange(contextWordsSetting.Split(','));
            }

            //  **利用者名がメアドの形の配備もある**ので、利用者名もメアドとして @ の前を取る
            foreach (string name in new string[] { userName, email })
            {
                if (!string.IsNullOrEmpty(name))
                {
                    words.Add(name);
                    int at = name.IndexOf('@');
                    if (0 < at)
                    {
                        words.Add(name.Substring(0, at));
                    }
                }
            }

            return words
                .Select(x => x.Trim())
                .Where(x => MinContextWordLength <= x.Length)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        /// <summary>一覧を読む</summary>
        /// <param name="filePath">配備が足す一覧のファイル（無ければ null）</param>
        /// <returns>一覧（大文字・小文字を区別しない比べ方の HashSet）</returns>
        public static HashSet<string> Load(string filePath)
        {
            HashSet<string> denied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            using (Stream stream = typeof(PasswordDenyList).GetTypeInfo().Assembly.GetManifestResourceStream(ResourceName))
            {
                //  **同梱の一覧が無いのは、ビルドの誤り**（csproj の EmbeddedResource）。黙って通さない
                if (stream == null)
                {
                    throw new InvalidOperationException("The embedded resource " + ResourceName + " is not found.");
                }

                PasswordDenyList.AddLines(denied, stream);
            }

            if (!string.IsNullOrEmpty(filePath))
            {
                try
                {
                    using (Stream stream = File.OpenRead(filePath))
                    {
                        PasswordDenyList.AddLines(denied, stream);
                    }
                }
                catch (Exception ex)
                {
                    //  **読めなくても、同梱の一覧で続ける**（パスワードの登録・変更を 500 にしない）
                    Logging.MyOperationTrace(string.Format(
                        "PasswordDenyListFilePath could not be read, so only the built-in list is used: {0}",
                        ex.GetType().Name));
                }
            }

            return denied;
        }

        /// <summary>1 行 1 件で足す（空の行は飛ばす。CRLF・LF のどちらでも）</summary>
        /// <param name="denied">一覧</param>
        /// <param name="stream">UTF-8 の Stream</param>
        private static void AddLines(HashSet<string> denied, Stream stream)
        {
            using (StreamReader reader = new StreamReader(stream, new UTF8Encoding(false)))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.Length != 0)
                    {
                        denied.Add(line);
                    }
                }
            }
        }

        /// <summary>断る理由の説明（利用者に見せる。要求の言語）</summary>
        /// <param name="reason">断る理由</param>
        /// <returns>説明（None なら null）</returns>
        public static string DescriptionOf(Reason reason)
        {
            switch (reason)
            {
                case Reason.Common:
                    return Resources.ApplicationUserManager.PasswordInDenyList;
                case Reason.ContextWord:
                    return Resources.ApplicationUserManager.PasswordHasContextWord;
                default:
                    return null;
            }
        }

        /// <summary>断る理由の Code</summary>
        /// <param name="reason">断る理由</param>
        /// <returns>Code（None なら null）</returns>
        public static string CodeOf(Reason reason)
        {
            switch (reason)
            {
                case Reason.Common:
                    return CommonCode;
                case Reason.ContextWord:
                    return ContextWordCode;
                default:
                    return null;
            }
        }
    }

#if !NETFX
    /// <summary>使わせないパスワードを断る IPasswordValidator（net10.0 版。#567）</summary>
    /// <remarks>
    /// **net48 版は `ApplicationUserManager.UpdatePassword` が同じことをする**
    /// （ASP.NET Identity 2 の `IIdentityValidator&lt;string&gt;` には利用者が渡らず、文脈に固有の語（利用者名）を照らせないため）。
    /// </remarks>
    public class DenyListPasswordValidator : IPasswordValidator<ApplicationUser>
    {
        /// <summary>ValidateAsync</summary>
        /// <param name="manager">UserManager</param>
        /// <param name="user">ApplicationUser</param>
        /// <param name="password">パスワード</param>
        /// <returns>IdentityResult</returns>
        public Task<IdentityResult> ValidateAsync(
            UserManager<ApplicationUser> manager, ApplicationUser user, string password)
        {
            PasswordDenyList.Reason reason = PasswordDenyList.Check(password, user?.UserName, user?.Email);

            if (reason == PasswordDenyList.Reason.None)
            {
                return Task.FromResult(IdentityResult.Success);
            }

            return Task.FromResult(IdentityResult.Failed(new IdentityError()
            {
                Code = PasswordDenyList.CodeOf(reason),
                Description = PasswordDenyList.DescriptionOf(reason)
            }));
        }
    }
#endif
}
