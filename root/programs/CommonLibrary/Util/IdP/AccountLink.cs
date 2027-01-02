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
//* クラス名        ：AccountLink
//* クラス日本語名  ：外部 ID をローカル アカウントに結び付けてよいかの判定
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/09/29  玄人 幸道         新規（#140 の段階 1）
//*  2026/10/01  玄人 幸道         鍵が常にメアドになったので、判定の引数を 1 つにした（#151 の段階 3）
//*  2026/10/31  玄人 幸道         Extensions/Sts から Util/IdP へ移した（配置の見直し。#294）
//*  2026/12/30  玄人 幸道         外部ログインで初めての利用者を作ってよいかの判定（MayCreateUserOnExternalSignIn）を足した（#628）
//*  2026/12/31  玄人 幸道         ID 連携で初めての利用者を作ってよいかの判定（MayCreateUserOnIdFederation）を足した（#633）
//*  2026/12/31  玄人 幸道         ID 連携だけでサインインさせるドメインの利用者の判定（MaySignInWithoutIdFederation・MaySignInByIdFederation）を足した（#639）
//*  2026/12/31  玄人 幸道         メアドを、ID 連携だけでサインインさせるドメインへ・から変えてよいかの判定（MayChangeEmail）を足した（#639）
//*  2026/12/31  玄人 幸道         メアドが未確認の既存の利用者には結び付けないようにした（NeedsConfirmedLocalEmail。#642）
//*  2026/12/31  玄人 幸道         ID 連携でだけ管理する利用者に、下流でアカウントを作る・変える操作をさせない判定（MayManageAccountWithoutIdFederation）を足した（#641）
//**********************************************************************************

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Extensions.Sts;

using System.Collections.Generic;

namespace MultiPurposeAuthSite.Util.IdP
{
    /// <summary>外部 ID を既存アカウントに結び付けてよいか（#140 の段階 1）</summary>
    public enum AccountLinkCheck
    {
        /// <summary>結び付けてよい</summary>
        Ok,

        /// <summary>上流が「検証済み」と言っていないメアドでは結び付けない</summary>
        NeedsVerifiedEmail,

        /// <summary>結び付ける先の既存の利用者のメアドが、未確認なので結び付けない（#642）</summary>
        NeedsConfirmedLocalEmail
    }

    /// <summary>
    /// 外部 ID（外部ログイン / ID フェデレーション）を、
    /// **既存のローカル アカウントに結び付けてよいか**を判定する（#140 の段階 1）。
    /// </summary>
    /// <remarks>
    /// **「連携キー」と「初回の突き合わせ」は別の話である。**
    ///
    /// | | 何をするか | 何を使うか |
    /// |---|---|---|
    /// | 連携キー | 上流の人とローカルの人を**恒久的に対応づける**（`UserLogins`） | 上流の識別子（`sub` / `userid`） |
    /// | **初回の突き合わせ** | リンクが無いとき、**既存アカウントに結ぶか**を決める | **ここでメアドを使っている** |
    ///
    /// **この判定は後者だけを扱う。** 前者（識別子）は `public` / `pairwise` のどちらでも
    /// 受け取った値をそのまま保存すればよく、判断の余地が無い。
    ///
    /// **メアドを鍵にして結ぶなら、上流が検証したメアドでなければならない。**
    /// 上流が利用者の申告をそのまま返す場合、**他人のメアドを名乗って既存アカウントに入り込める。**
    /// アカウント リンクに未検証のメアドを使わないのは OIDC の定石であり、
    /// **この実装に固有の事情ではない。**
    ///
    /// **既定は安全側（要求する）。** `RequireVerifiedEmailForAccountLinking` を false にすると
    /// 従来どおりになるが、**下位互換のために穴を開けたままにする既定にはしない。**
    /// </remarks>
    public static class AccountLink
    {
        /// <summary>
        /// 既存アカウントに結び付けてよいかを判定する。
        /// </summary>
        /// <param name="emailVerified">
        /// 上流が返した `email_verified`（クレームの値、または JSON の値を文字列にしたもの）。
        /// **無い場合は null / 空**を渡す（「返さない」と「false」は同じ扱いにする）。
        /// </param>
        /// <param name="existingEmailConfirmed">結び付ける先の既存の利用者の `EmailConfirmed`（#642）</param>
        /// <returns>AccountLinkCheck</returns>
        /// <remarks>
        /// **引数から `emailIsMatchingKey` を落とした**（#151 の段階 3）。
        /// 以前は `RequireUniqueEmail` が false の配備で**鍵が上流の識別子**になり、
        /// メアドは一致の確認にしか使っていなかったため、判定の対象外にしていた。
        /// **メアドは常に在って一意になったので、常に鍵である。**
        /// </remarks>
        public static AccountLinkCheck CheckLinkToExistingUser(string emailVerified, bool existingEmailConfirmed)
        {
            // **結び付ける先の既存の利用者のメアドが未確認なら、結び付けない**（#642）。
            //   **未確認の利用者は、メアドの持ち主が作ったとは限らない**（サインアップは、確認の前に利用者を作り、パスワードを決めさせる）。
            //   結び付けると、上流の利用者と、未確認の利用者を作った者のパスワードが、同じアカウントを指す。
            //   **設定（RequireVerifiedEmailForAccountLinking）によらず断る**（人の判断。下流のメアドの確認は、下流が自分で済ませられる）。
            if (!existingEmailConfirmed)
            {
                return AccountLinkCheck.NeedsConfirmedLocalEmail;
            }

            if (!Config.RequireVerifiedEmailForAccountLinking)
            {
                // 従来どおり（設定で明示的に戻した場合）。
                return AccountLinkCheck.Ok;
            }

            return AccountLink.IsVerified(emailVerified)
                ? AccountLinkCheck.Ok : AccountLinkCheck.NeedsVerifiedEmail;
        }

        /// <summary>
        /// 新規に作るアカウントの `EmailConfirmed` に何を入れるか。
        /// </summary>
        /// <param name="emailVerified">上流が返した `email_verified`</param>
        /// <returns>確認済みとして扱うなら true</returns>
        /// <remarks>
        /// **以前は、上流の言い値に関わらず true を入れていた。**
        /// そのままだと、**未検証のメアドが「確認済み」としてローカルに定着**し、
        /// 後の突き合わせ（この後にサインアップする正当な利用者との衝突）に影響する。
        /// **設定で従来どおりにも戻せる。**
        /// </remarks>
        public static bool EmailConfirmedForNewUser(string emailVerified)
        {
            if (!Config.RequireVerifiedEmailForAccountLinking)
            {
                // 従来どおり（設定で明示的に戻した場合）。
                return true;
            }

            return AccountLink.IsVerified(emailVerified);
        }

        /// <summary>外部ログイン（Google・Microsoft・Facebook・Twitter）で、初めての利用者を作ってよいか（#628）</summary>
        /// <returns>作ってよければ true（`EnableSignupProcess`）</returns>
        /// <remarks>
        /// **以前は `EnableSignupProcess` をサインアップの画面でしか見ておらず、false にしても、外部ログインで初めての利用者を作っていた**
        /// （`Role_User`・`Role_Admin` も付く）。**false なら作らず、既存の利用者への結び付けとサインインは通す。**
        /// **ID 連携（管理者が登録した上流の OP・IdP）は、この設定で閉じない** — **上流から初めての利用者を作るかと、事前の登録（ID の同期）は、別に決める。**
        /// </remarks>
        public static bool MayCreateUserOnExternalSignIn()
        {
            return Config.EnableSignupProcess;
        }

        /// <summary>ID 連携（管理者が登録した上流の OP・IdP）で、初めての利用者を作ってよいか（#633）</summary>
        /// <param name="upstream">戻りを受けた上流の登録（分からなければ null）</param>
        /// <returns>作ってよければ true（上流の登録の `CreateUsers`）</returns>
        /// <remarks>
        /// **上流ごとに決める**（`IdFederationUpstream.CreateUsers`。設定の行の `create_users`・単数キーの `IdFederationCreateUsers`）。
        /// **以前は、上流によらず作っていた**ので、**特定の上流の利用者だけを、事前に登録（ID の同期）した利用者に限れなかった**
        /// （ハイブリッド IdP の下流は、IdP 単体の構成も持つので `EnableSignupProcess=false` にできない）。
        /// **false なら作らない。** 上流の鍵で結び付いた利用者と、メアドで結び付く事前に登録した利用者のサインインは、今のまま通す。
        /// **`EnableSignupProcess` は見ない**（#628 で、ID 連携はこの設定で閉じないと決めた）。
        /// **上流が分からない（null）なら作らない**（戻りの口は、上流を引けなければ先に断るので、ここには来ない）。
        /// </remarks>
        public static bool MayCreateUserOnIdFederation(IdFederationUpstream upstream)
        {
            return upstream != null && upstream.CreateUsers;
        }

        /// <summary>ID 連携を伴わずに（パスワード・パスキー・ROPC・外部ログインで）サインインしてよいか（#639）</summary>
        /// <param name="email">利用者のメアド（ローカルの利用者の行の値）</param>
        /// <returns>してよければ true（メアドのドメインが、どの上流の `email_domains` にも入らない）</returns>
        /// <remarks>
        /// **メアドのドメインが、設定のどこかの上流の `email_domains` に入る利用者は、ID 連携でだけサインインできる**（`IdFederationUpstream.EmailDomains`）。
        /// **上流の側の認証（2FA・退職による無効化など）を、下流のパスワードで越えさせないため。** **管理者も例外にしない。**
        /// **使えない・無効にした上流の行のドメインも数える**（上流を止めても、そのドメインの利用者がパスワードで入れるようにならない）。
        /// メアドが無い・ドメインの無いメアドなら、してよい（どのドメインにも入らない）。
        /// </remarks>
        public static bool MaySignInWithoutIdFederation(string email)
        {
            return AccountLink.MaySignInWithoutIdFederation(email, IdFederationUpstreams.Configured());
        }

        /// <summary>ID 連携を伴わずにサインインしてよいか（上流の列を渡す版。単体テスト用。#639）</summary>
        /// <param name="email">利用者のメアド</param>
        /// <param name="upstreams">上流の列</param>
        /// <returns>してよければ true</returns>
        public static bool MaySignInWithoutIdFederation(string email, IEnumerable<IdFederationUpstream> upstreams)
        {
            return AccountLink.UpstreamsOnlyFor(email, upstreams).Count == 0;
        }

        /// <summary>下流で、ID 連携を伴わずにアカウントを作る・変える操作をしてよいか（#641）</summary>
        /// <param name="email">利用者のメアド（サインアップなら入力したメアド。ほかはローカルの利用者の行の値）</param>
        /// <returns>してよければ true（メアドのドメインが、どの上流の `email_domains` にも入らない）</returns>
        /// <remarks>
        /// **上流の `email_domains` に入るドメインの利用者は、上流で管理する**（#639・#641）。下流では次をさせない：
        /// サインアップ、パスワードの設定・変更・失念からのリセット、ほかのサインインの手段の追加（パスキー・外部ログイン）、
        /// 利用者名の変更、アカウントの削除（人の判断）。**メアドの変更は `MayChangeEmail`**（#639）。
        /// **同意の取り消し・セッションの終わり・個人データの参照・2FA（電話・認証アプリ）の有効化は、させる**（上流の管理を越えない。
        /// 2FA は単独でサインインに使えない。2FA を求める配備（#569）で、先へ進めなくならないように。人の判断）。
        /// **判定は `MaySignInWithoutIdFederation` と同じ**（ドメインで決める。利用者が居るかには依らない）。
        /// </remarks>
        public static bool MayManageAccountWithoutIdFederation(string email)
        {
            return AccountLink.MaySignInWithoutIdFederation(email, IdFederationUpstreams.Configured());
        }

        /// <summary>下流で、ID 連携を伴わずにアカウントを作る・変える操作をしてよいか（上流の列を渡す版。単体テスト用。#641）</summary>
        /// <param name="email">利用者のメアド</param>
        /// <param name="upstreams">上流の列</param>
        /// <returns>してよければ true</returns>
        public static bool MayManageAccountWithoutIdFederation(string email, IEnumerable<IdFederationUpstream> upstreams)
        {
            return AccountLink.MaySignInWithoutIdFederation(email, upstreams);
        }

        /// <summary>利用者が自分のメアドを変えてよいか（#639）</summary>
        /// <param name="currentEmail">今のメアド（ローカルの利用者の行の値）</param>
        /// <param name="newEmail">変更先のメアド</param>
        /// <returns>変えてよければ true（どちらのドメインも、どの上流の `email_domains` にも入らない）</returns>
        /// <remarks>
        /// **今のメアドか変更先のメアドのどちらかが、上流の `email_domains` に入るなら、利用者の管理画面では変えさせない。**
        /// **ドメインの外へ変えると、ID 連携でだけサインインさせる制限から、本人が自分を外せる**（パスワードを決めてから変えれば、上流で無効にされた後も、パスワードで入れる）。
        /// **ドメインの中へ変える向きも断る**（そのドメインの利用者は、上流で管理する。下流の画面で名乗らせない）。
        /// **管理者の編集画面（`UsersAdmin`）には当てない**（管理者の権限で直す）。**要求の口と、確認のリンクの口の両方で見る**（設定を足す前に送ったリンクも断る）。
        /// </remarks>
        public static bool MayChangeEmail(string currentEmail, string newEmail)
        {
            return AccountLink.MayChangeEmail(currentEmail, newEmail, IdFederationUpstreams.Configured());
        }

        /// <summary>利用者が自分のメアドを変えてよいか（上流の列を渡す版。単体テスト用。#639）</summary>
        /// <param name="currentEmail">今のメアド</param>
        /// <param name="newEmail">変更先のメアド</param>
        /// <param name="upstreams">上流の列</param>
        /// <returns>変えてよければ true</returns>
        public static bool MayChangeEmail(string currentEmail, string newEmail, IEnumerable<IdFederationUpstream> upstreams)
        {
            List<IdFederationUpstream> list = new List<IdFederationUpstream>(upstreams ?? new IdFederationUpstream[0]);

            return AccountLink.MaySignInWithoutIdFederation(currentEmail, list)
                && AccountLink.MaySignInWithoutIdFederation(newEmail, list);
        }

        /// <summary>この上流からの ID 連携でサインインしてよいか（#639）</summary>
        /// <param name="email">利用者のメアド（上流が返した値と、結び付くローカルの利用者の行の値の、それぞれで呼ぶ）</param>
        /// <param name="upstream">戻りを受けた上流の登録（分からなければ null）</param>
        /// <returns>してよければ true</returns>
        /// <remarks>
        /// **メアドのドメインがどの上流の `email_domains` にも入らなければ、してよい**（以前と同じ）。
        /// **入るなら、そのドメインを書いた上流からの ID 連携だけ、してよい** — **ほかの上流（同じメアドを名乗れる上流）からは断る**
        /// （上流の側の 2FA・無効化を、別の上流で越えさせない）。**上流が分からない（null）なら断る。**
        /// </remarks>
        public static bool MaySignInByIdFederation(string email, IdFederationUpstream upstream)
        {
            return AccountLink.MaySignInByIdFederation(email, upstream, IdFederationUpstreams.Configured());
        }

        /// <summary>この上流からの ID 連携でサインインしてよいか（上流の列を渡す版。単体テスト用。#639）</summary>
        /// <param name="email">利用者のメアド</param>
        /// <param name="upstream">戻りを受けた上流の登録</param>
        /// <param name="upstreams">上流の列</param>
        /// <returns>してよければ true</returns>
        public static bool MaySignInByIdFederation(
            string email, IdFederationUpstream upstream, IEnumerable<IdFederationUpstream> upstreams)
        {
            List<string> keys = AccountLink.UpstreamsOnlyFor(email, upstreams);

            if (keys.Count == 0)
            {
                return true;
            }

            return upstream != null && keys.Contains(upstream.Key);
        }

        /// <summary>メアドのドメインを取る（#639）</summary>
        /// <param name="email">メアド</param>
        /// <returns>最後の `@` より後ろを小文字にしたもの（無ければ null）</returns>
        /// <remarks>
        /// **最後の `@` で分ける**（ローカル部には、引用符で `@` を入れられる。RFC 5321 §4.1.2）。
        /// **小文字にそろえる**（ドメインは大文字小文字を区別しない。RFC 4343。`email_domains` も小文字にそろえてある）。
        /// </remarks>
        public static string EmailDomainOf(string email)
        {
            if (string.IsNullOrEmpty(email))
            {
                return null;
            }

            int at = email.LastIndexOf('@');

            if (at < 0)
            {
                return null;
            }

            string domain = email.Substring(at + 1).Trim().ToLowerInvariant();

            return (domain.Length == 0) ? null : domain;
        }

        /// <summary>メアドのドメインを `email_domains` に書いた上流の鍵（#639）</summary>
        /// <param name="email">メアド</param>
        /// <param name="upstreams">上流の列</param>
        /// <returns>上流の鍵の列（無ければ空の列）</returns>
        private static List<string> UpstreamsOnlyFor(string email, IEnumerable<IdFederationUpstream> upstreams)
        {
            List<string> keys = new List<string>();
            string domain = AccountLink.EmailDomainOf(email);

            if (domain == null || upstreams == null)
            {
                return keys;
            }

            foreach (IdFederationUpstream upstream in upstreams)
            {
                if (upstream != null && upstream.EmailDomains != null
                    && System.Array.IndexOf(upstream.EmailDomains, domain) >= 0)
                {
                    keys.Add(upstream.Key);
                }
            }

            return keys;
        }

        /// <summary>`email_verified` の値を読む（無い / 読めない は false）</summary>
        /// <param name="emailVerified">値</param>
        /// <returns>true と読めれば true</returns>
        /// <remarks>
        /// **クレームなら文字列の "true"、JSON なら真偽値**で来る。
        /// **どちらも文字列にしてから見る。** 大文字小文字は問わない。
        /// </remarks>
        private static bool IsVerified(string emailVerified)
        {
            if (string.IsNullOrEmpty(emailVerified))
            {
                return false;
            }

            return bool.TryParse(emailVerified, out bool verified) && verified;
        }
    }
}
