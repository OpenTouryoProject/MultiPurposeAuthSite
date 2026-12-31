//**********************************************************************************
//* Copyright (C) 2017 Hitachi Solutions,Ltd.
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
//* クラス名        ：IdFederationEmailDomainsTests
//* クラス日本語名  ：ID 連携だけでサインインさせるメアドのドメインの判定のテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規作成（#639）
//*  2026/12/31  玄人 幸道         メアドの変更の判定（MayChangeEmail）を足した（#639）
//*  2026/12/31  玄人 幸道         アカウントを作る・変える操作の判定（MayManageAccountWithoutIdFederation）を足した（#641）
//**********************************************************************************

using System.Collections.Generic;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// ID 連携だけでサインインさせるメアドのドメイン（`IdFederationUpstream.EmailDomains`・`AccountLink.MaySignInWithoutIdFederation`・
    /// `AccountLink.MaySignInByIdFederation`。#639）
    /// </summary>
    /// <remarks>
    /// **設定の読み方（行の `email_domains`・単数キーの `IdFederationEmailDomains`）と、判定をここで測る。**
    /// 両版のコントローラとトークン エンドポイントが断ることは、E2E で測る（外部ログイン（ソーシャル）は E2E に相手が無いので、判定だけをここで測る）。
    /// </remarks>
    public class IdFederationEmailDomainsTests
    {
        /// <summary>空白かカンマで区切った列挙を読み、先頭の @ を除き、小文字にそろえ、重ねを除く。読めない値は使わない</summary>
        /// <param name="value">email_domains の値</param>
        /// <param name="expected">読んだドメイン（空白区切り）</param>
        [Theory]
        [InlineData(null, "")]
        [InlineData("", "")]
        [InlineData("corp.example", "corp.example")]
        [InlineData("corp.example sub.corp.example", "corp.example sub.corp.example")]
        [InlineData(" Corp.Example ,@x.example\tY.example ", "corp.example x.example y.example")]
        [InlineData("corp.example CORP.example", "corp.example")]
        [InlineData("a@b.example .corp.example corp.example. a/b.example a:b.example ok.example", "ok.example")]
        [InlineData("*.corp.example corp..example \uFF43orp.example ok.example", "ok.example")]
        [Basis("設計：IdFederationUpstreams.EmailDomains の remarks / #639")]
        public void email_domainsは空白かカンマで区切って列挙できる(string value, string expected)
        {
            // **読めない値は操作ログに書く**ので、ログが読む設定を用意する
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });

            Assert.Equal(expected, string.Join(" ", IdFederationUpstreams.EmailDomains(value)));
        }

        /// <summary>メアドのドメインは、最後の @ より後ろを小文字にしたもの</summary>
        /// <param name="email">メアド</param>
        /// <param name="expected">ドメイン（無ければ null）</param>
        [Theory]
        [InlineData("user@Corp.Example", "corp.example")]
        [InlineData("\"a@b\"@c.example", "c.example")]
        [InlineData("no-domain", null)]
        [InlineData("user@", null)]
        [InlineData("", null)]
        [InlineData(null, null)]
        [Basis("設計：AccountLink.EmailDomainOf の remarks / RFC 4343 / #639")]
        public void メアドのドメインは最後のアットより後ろを小文字にする(string email, string expected)
        {
            Assert.Equal(expected, AccountLink.EmailDomainOf(email));
        }

        /// <summary>一覧に入るドメインの利用者は、ID 連携を伴わずにサインインできない（完全一致・大文字小文字は区別しない）</summary>
        /// <param name="email">利用者のメアド</param>
        /// <param name="expected">ID 連携を伴わずにサインインしてよいか</param>
        [Theory]
        [InlineData("user@corp.example", false)]
        [InlineData("User@CORP.EXAMPLE", false)]
        [InlineData("user@sub.corp.example", true)]
        [InlineData("user@evilcorp.example", true)]
        [InlineData("user@corp.example.evil", true)]
        [InlineData("user@other.example", true)]
        [InlineData("no-domain", true)]
        [InlineData(null, true)]
        [Basis("設計：AccountLink.MaySignInWithoutIdFederation の remarks / #639")]
        public void 一覧に入るドメインの利用者はID連携を伴わずにサインインできない(string email, bool expected)
        {
            Assert.Equal(expected, AccountLink.MaySignInWithoutIdFederation(email, IdFederationEmailDomainsTests.Upstreams()));
        }

        /// <summary>一覧に入るドメインの利用者には、下流でアカウントを作る・変える操作をさせない（判定はサインインと同じ）</summary>
        /// <param name="email">利用者のメアド</param>
        /// <param name="expected">させてよいか</param>
        [Theory]
        [InlineData("user@corp.example", false)]
        [InlineData("User@CORP.EXAMPLE", false)]
        [InlineData("user@sub.corp.example", true)]
        [InlineData("user@evilcorp.example", true)]
        [InlineData("user@other.example", true)]
        [InlineData("no-domain", true)]
        [InlineData(null, true)]
        [Basis("設計：AccountLink.MayManageAccountWithoutIdFederation の remarks / #641")]
        public void 一覧に入るドメインの利用者には下流でアカウントを作る変える操作をさせない(string email, bool expected)
        {
            Assert.Equal(expected, AccountLink.MayManageAccountWithoutIdFederation(email, IdFederationEmailDomainsTests.Upstreams()));
            Assert.True(AccountLink.MayManageAccountWithoutIdFederation(email, null));
        }

        /// <summary>無効にした上流の行のドメインも数える（上流を止めても、パスワードで入れるようにならない）</summary>
        [Fact]
        [Basis("設計：AccountLink.MaySignInWithoutIdFederation の remarks / #639")]
        public void 無効にした上流の行のドメインも数える()
        {
            List<IdFederationUpstream> upstreams = new List<IdFederationUpstream>()
            {
                new IdFederationUpstream() { Key = "stopped", Enabled = false, EmailDomains = new string[] { "corp.example" } }
            };

            Assert.False(AccountLink.MaySignInWithoutIdFederation("user@corp.example", upstreams));
            Assert.True(AccountLink.MaySignInWithoutIdFederation("user@corp.example", new List<IdFederationUpstream>()));
            Assert.True(AccountLink.MaySignInWithoutIdFederation("user@corp.example", null));
        }

        /// <summary>一覧に入るドメインの利用者は、そのドメインを書いた上流からの ID 連携でだけサインインできる</summary>
        [Fact]
        [Basis("設計：AccountLink.MaySignInByIdFederation の remarks / #639")]
        public void そのドメインを書いた上流からのID連携でだけサインインできる()
        {
            List<IdFederationUpstream> upstreams = IdFederationEmailDomainsTests.Upstreams();
            IdFederationUpstream corp = upstreams[0];
            IdFederationUpstream other = upstreams[1];
            IdFederationUpstream both = upstreams[2];

            // 書いた上流からは通す。書いていない上流と、分からない上流（null）は断る
            Assert.True(AccountLink.MaySignInByIdFederation("user@corp.example", corp, upstreams));
            Assert.False(AccountLink.MaySignInByIdFederation("user@corp.example", other, upstreams));
            Assert.False(AccountLink.MaySignInByIdFederation("user@corp.example", null, upstreams));

            // 2 つの上流に書いたドメインは、どちらからでも通す
            Assert.True(AccountLink.MaySignInByIdFederation("user@shared.example", corp, upstreams));
            Assert.True(AccountLink.MaySignInByIdFederation("user@shared.example", both, upstreams));
            Assert.False(AccountLink.MaySignInByIdFederation("user@shared.example", other, upstreams));

            // どの上流にも書いていないドメインは、以前と同じく、どの上流からでも通す
            Assert.True(AccountLink.MaySignInByIdFederation("user@free.example", other, upstreams));
            Assert.True(AccountLink.MaySignInByIdFederation("user@free.example", null, upstreams));
        }

        /// <summary>利用者は、メアドを一覧に入るドメインへも、そのドメインからも変えられない（ほかのドメインどうしは変えられる）</summary>
        /// <param name="current">今のメアド</param>
        /// <param name="next">変更先のメアド</param>
        /// <param name="expected">変えてよいか</param>
        [Theory]
        [InlineData("user@corp.example", "user@free.example", false)]
        [InlineData("user@free.example", "user@corp.example", false)]
        [InlineData("user@Corp.Example", "user2@corp.example", false)]
        [InlineData("user@free.example", "user@other.free.example", true)]
        [InlineData("user@free.example", "user@sub.corp.example", true)]
        [InlineData(null, "user@free.example", true)]
        [InlineData(null, "user@shared.example", false)]
        [Basis("設計：AccountLink.MayChangeEmail の remarks / #639")]
        public void メアドは一覧に入るドメインへもドメインからも変えられない(string current, string next, bool expected)
        {
            Assert.Equal(expected, AccountLink.MayChangeEmail(current, next, IdFederationEmailDomainsTests.Upstreams()));
        }

        /// <summary>設定の行は、行ごとの email_domains を読む。無効にした行も Configured に入る</summary>
        [Fact]
        [Basis("設計：IdFederationUpstream.EmailDomains の remarks / IdFederationUpstreams.Configured の remarks / #639")]
        public void 設定の行は行ごとのemail_domainsを読む()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "IdFederationRedirectEndpoint", "https://rp.example/Account/IDFederationRedirectEndPoint" },
                { "IdFederationUpstreams:corp:protocol", "oidc" },
                { "IdFederationUpstreams:corp:authorize_endpoint", "https://op.example/authorize" },
                { "IdFederationUpstreams:corp:token_endpoint", "https://op.example/token" },
                { "IdFederationUpstreams:corp:userinfo_endpoint", "https://op.example/userinfo" },
                { "IdFederationUpstreams:corp:email_domains", "corp.example, sub.corp.example" },
                { "IdFederationUpstreams:stopped:protocol", "oidc" },
                { "IdFederationUpstreams:stopped:enabled", "false" },
                { "IdFederationUpstreams:stopped:email_domains", "stopped.example" },
                { "IdFederationUpstreams:open:protocol", "oidc" },
                { "IdFederationUpstreams:open:authorize_endpoint", "https://op2.example/authorize" },
                { "IdFederationUpstreams:open:token_endpoint", "https://op2.example/token" },
                { "IdFederationUpstreams:open:userinfo_endpoint", "https://op2.example/userinfo" }
            });

            Assert.Equal("corp.example sub.corp.example", string.Join(" ", IdFederationUpstreams.Get("corp").EmailDomains));
            Assert.Empty(IdFederationUpstreams.Get("open").EmailDomains);

            Assert.False(AccountLink.MaySignInWithoutIdFederation("user@sub.corp.example"));
            Assert.False(AccountLink.MaySignInWithoutIdFederation("user@stopped.example"));
            Assert.True(AccountLink.MaySignInWithoutIdFederation("user@open.example"));

            Assert.True(AccountLink.MaySignInByIdFederation("user@corp.example", IdFederationUpstreams.Get("corp")));
            Assert.False(AccountLink.MaySignInByIdFederation("user@corp.example", IdFederationUpstreams.Get("open")));
        }

        /// <summary>単数キーの上流（OIDC・SAML2 の両方）は、IdFederationEmailDomains を読む</summary>
        [Fact]
        [Basis("設計：Config.IdFederationEmailDomains の remarks / #639")]
        public void 単数キーの上流はIdFederationEmailDomainsを読む()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "IdFederationEmailDomains", "corp.example x.example" },
                { "IdFederationRedirectEndpoint", "https://rp.example/Account/IDFederationRedirectEndPoint" },
                { "IdFederationAuthorizeEndpoint", "https://op.example/authorize" },
                { "IdFederationTokenEndpoint", "https://op.example/token" },
                { "IdFederationUserInfoEndpoint", "https://op.example/userinfo" },
                { "IdFederationSaml2ResponseEndpoint", "https://rp.example/Account/IDFederationAssertionConsumerService" },
                { "IdFederationSaml2IssuerId", "https://idp.example" },
                { "IdFederationSaml2MetadataUrl", "https://idp.example/samlmetadata" }
            });

            Assert.Equal("corp.example x.example",
                string.Join(" ", IdFederationUpstreams.Get(IdFederationUpstreams.DefaultOidcKey).EmailDomains));
            Assert.Equal("corp.example x.example",
                string.Join(" ", IdFederationUpstreams.Get(IdFederationUpstreams.DefaultSaml2Key).EmailDomains));

            Assert.False(AccountLink.MaySignInWithoutIdFederation("user@x.example"));
            Assert.True(AccountLink.MaySignInByIdFederation("user@x.example", IdFederationUpstreams.Get(IdFederationUpstreams.DefaultSaml2Key)));
        }

        /// <summary>測る上流の列（corp・other・both）</summary>
        /// <returns>上流の列</returns>
        private static List<IdFederationUpstream> Upstreams()
        {
            return new List<IdFederationUpstream>()
            {
                new IdFederationUpstream() { Key = "corp", EmailDomains = new string[] { "corp.example", "shared.example" } },
                new IdFederationUpstream() { Key = "other" },
                new IdFederationUpstream() { Key = "both", EmailDomains = new string[] { "shared.example" } }
            };
        }
    }
}
