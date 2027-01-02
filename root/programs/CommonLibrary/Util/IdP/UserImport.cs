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
//* クラス名        ：UserImport
//* クラス日本語名  ：利用者の一括取り込みの、一覧の読み方と行ごとの確かめ（ライブラリ）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規（ID 連携の上流の利用者を、下流に一括で事前に登録する。#640）
//**********************************************************************************

using MultiPurposeAuthSite.Co;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;

/// <summary>MultiPurposeAuthSite.Util.IdP</summary>
namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>取り込みの行の結果（#640）</summary>
    public enum UserImportOutcome
    {
        /// <summary>作った</summary>
        Created,
        /// <summary>同じ利用者名か同じメアドの利用者が、既に在る（作らず、変えない）</summary>
        AlreadyExists,
        /// <summary>列の数が 2 つか 3 つでない、または引用符を含む</summary>
        InvalidColumns,
        /// <summary>利用者名が使えない（空・`@` を含む・長すぎる）</summary>
        InvalidUserName,
        /// <summary>メアドの形が誤り、または長すぎる</summary>
        InvalidEmail,
        /// <summary>同じ利用者名か同じメアドが、一覧の中で重なっている</summary>
        DuplicateInList,
        /// <summary>管理のロール（SystemAdmin・Admin）を書いている</summary>
        AdministrativeRole,
        /// <summary>在らないロールを書いている</summary>
        UnknownRole,
        /// <summary>作ろうとして、利用者の管理の部品が断った</summary>
        Failed
    }

    /// <summary>取り込みの 1 行（#640）</summary>
    public sealed class UserImportRow
    {
        /// <summary>貼った一覧の中の行の番号（1 から）</summary>
        public int LineNumber { get; set; }

        /// <summary>利用者名</summary>
        public string UserName { get; set; }

        /// <summary>メアド</summary>
        public string Email { get; set; }

        /// <summary>付けるロール（空の欄なら User）</summary>
        public List<string> Roles { get; set; } = new List<string>();

        /// <summary>読む段で断った理由（断っていなければ null）</summary>
        public UserImportOutcome? Refusal { get; set; }
    }

    /// <summary>
    /// 利用者の一括取り込みの、一覧の読み方と行ごとの確かめ（#640）
    /// </summary>
    /// <remarks>
    /// **ID 連携の上流の利用者を、下流に事前に登録する**（#633 の `create_users=false` の上流は、事前に登録した利用者にだけ結び付く）。
    /// **管理画面（`/UsersAdmin/Import`）から使う。** 利用者は、メアドを確認済みにし、パスワードを持たせずに作る（人の判断）。
    ///
    /// | 一覧の形 | |
    /// |---|---|
    /// | 1 行 | `利用者名,メアド[,ロール]`。ロールが複数なら `;` で区切る。空の欄なら `User` |
    /// | 見出し | 最初の行の 1 列目が `UserName`（大文字小文字は区別しない）なら、飛ばす |
    /// | 空の行 | 飛ばす（行の数に数えない） |
    /// | 引用符 | 受けない（`"` を含む行は、列の誤りとして断る）。利用者名・メアドに `,` は入らない |
    ///
    /// **行ごとに確かめ、通った行だけを作る**（全部か無しか、にしない）。
    /// **同じ利用者名か同じメアドが一覧の中で重なる行は、どれも作らない**（どちらが正しいか決まらない）。
    /// **管理のロール（`SystemAdmin`・`Admin`）は付けない**（一覧の書き違い 1 つで管理者を増やさない。人の判断）。
    /// **行の数が上限（`Config.UsersImportMaxRows`）を超えたら、何も作らない。**
    /// </remarks>
    public static class UserImport
    {
        /// <summary>行の数の上限の既定</summary>
        public const int DefaultMaxRows = 1000;

        /// <summary>一覧を読む</summary>
        /// <param name="text">貼った一覧</param>
        /// <param name="maxRows">行の数の上限</param>
        /// <param name="rows">読んだ行（断った行も、理由を付けて入れる）</param>
        /// <returns>上限の中なら true（超えたら false で、rows は空）</returns>
        public static bool TryParse(string text, int maxRows, out List<UserImportRow> rows)
        {
            rows = new List<UserImportRow>();

            string[] lines = (text ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
            bool first = true;

            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i];

                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                string[] columns = line.Split(',').Select(x => x.Trim()).ToArray();

                // **見出しの行は飛ばす**（最初の行の 1 列目が UserName）
                if (first)
                {
                    first = false;

                    if (string.Equals(columns[0], "UserName", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                }

                rows.Add(UserImport.ParseRow(i + 1, line, columns));
            }

            if (maxRows < rows.Count)
            {
                rows = new List<UserImportRow>();
                return false;
            }

            UserImport.RefuseDuplicates(rows);
            return true;
        }

        /// <summary>ロールを確かめ、在るロールの名前にそろえる</summary>
        /// <param name="row">行（Roles を、在るロールの名前に書き換える）</param>
        /// <param name="existingRoles">在るロールの名前</param>
        /// <returns>断る理由（通れば null）</returns>
        /// <remarks>
        /// **管理のロールは、在っても付けない**（`AdministrativeRole`）。**在らないロールは `UnknownRole`。**
        /// 大文字小文字は区別せずに引き、在るロールの名前（大文字小文字）にそろえる。
        /// </remarks>
        public static UserImportOutcome? CheckRoles(UserImportRow row, IEnumerable<string> existingRoles)
        {
            List<string> existing = (existingRoles ?? new string[0]).ToList();
            List<string> resolved = new List<string>();

            foreach (string role in row.Roles)
            {
                if (string.Equals(role, Const.Role_SystemAdmin, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(role, Const.Role_Admin, StringComparison.OrdinalIgnoreCase))
                {
                    return UserImportOutcome.AdministrativeRole;
                }

                string name = existing.FirstOrDefault(x => string.Equals(x, role, StringComparison.OrdinalIgnoreCase));

                if (name == null)
                {
                    return UserImportOutcome.UnknownRole;
                }

                if (!resolved.Contains(name))
                {
                    resolved.Add(name);
                }
            }

            row.Roles = resolved;
            return null;
        }

        /// <summary>1 行を読む</summary>
        /// <param name="lineNumber">行の番号</param>
        /// <param name="line">行</param>
        /// <param name="columns">列</param>
        /// <returns>行</returns>
        private static UserImportRow ParseRow(int lineNumber, string line, string[] columns)
        {
            UserImportRow row = new UserImportRow() { LineNumber = lineNumber };

            if (line.Contains("\"") || columns.Length < 2 || 3 < columns.Length)
            {
                row.Refusal = UserImportOutcome.InvalidColumns;
                return row;
            }

            row.UserName = columns[0];
            row.Email = columns[1];

            string roles = (columns.Length == 3) ? columns[2] : "";

            row.Roles = roles.Split(';').Select(x => x.Trim())
                .Where(x => x.Length != 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            if (row.Roles.Count == 0)
            {
                row.Roles.Add(Const.Role_User);
            }

            // **利用者名は、管理画面の作成と同じ規則**（`@` を含まない。#151。長さは画面の上限。#516）
            if (!UserIdentifier.IsValidUserName(row.UserName)
                || Const.MaxLengthOfUserName < row.UserName.Length
                || row.UserName.Any(c => char.IsControl(c)))
            {
                row.Refusal = UserImportOutcome.InvalidUserName;
                return row;
            }

            // **メアドは、画面と同じ形の確かめと、列の幅**（#515）
            if (string.IsNullOrEmpty(row.Email)
                || !new EmailAddressAttribute().IsValid(row.Email)
                || !UserIdentifier.IsWithinMaxLengthOfEmail(row.Email)
                || row.Email.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
            {
                row.Refusal = UserImportOutcome.InvalidEmail;
                return row;
            }

            return row;
        }

        /// <summary>一覧の中で、同じ利用者名か同じメアドが重なる行を、どれも断る</summary>
        /// <param name="rows">行</param>
        private static void RefuseDuplicates(List<UserImportRow> rows)
        {
            List<UserImportRow> readable = rows.Where(x => x.Refusal == null).ToList();

            HashSet<string> names = new HashSet<string>(
                readable.GroupBy(x => x.UserName, StringComparer.OrdinalIgnoreCase)
                    .Where(g => 1 < g.Count()).Select(g => g.Key), StringComparer.OrdinalIgnoreCase);

            HashSet<string> emails = new HashSet<string>(
                readable.GroupBy(x => x.Email, StringComparer.OrdinalIgnoreCase)
                    .Where(g => 1 < g.Count()).Select(g => g.Key), StringComparer.OrdinalIgnoreCase);

            foreach (UserImportRow row in readable)
            {
                if (names.Contains(row.UserName) || emails.Contains(row.Email))
                {
                    row.Refusal = UserImportOutcome.DuplicateInList;
                }
            }
        }
    }
}
