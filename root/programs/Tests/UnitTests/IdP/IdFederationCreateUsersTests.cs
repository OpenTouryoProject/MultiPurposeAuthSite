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
//* クラス名        ：IdFederationCreateUsersTests
//* クラス日本語名  ：ID 連携で初めての利用者を作ってよいかの判定のテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/31  玄人 幸道         新規作成（#633）
//**********************************************************************************

using System.Collections.Generic;

using MultiPurposeAuthSite.Co;
using MultiPurposeAuthSite.Util.IdP;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.IdP
{
    /// <summary>
    /// ID 連携で、上流から初めて来た利用者を作ってよいか（`IdFederationUpstream.CreateUsers`・`AccountLink.MayCreateUserOnIdFederation`。#633）
    /// </summary>
    /// <remarks>
    /// **設定の読み方（行の `create_users`・単数キーの `IdFederationCreateUsers`）をここで測る。**
    /// 両版のコントローラが作らずに断ることは、E2E で測る。
    /// </remarks>
    public class IdFederationCreateUsersTests
    {
        /// <summary>空・未設定は作る。false は作らない。読めない値は作らない</summary>
        /// <param name="value">create_users の値</param>
        /// <param name="expected">作るか</param>
        [Theory]
        [InlineData(null, true)]
        [InlineData("", true)]
        [InlineData("true", true)]
        [InlineData("True", true)]
        [InlineData("false", false)]
        [InlineData("False", false)]
        [InlineData("flase", false)]
        [InlineData("no", false)]
        [Basis("設計：IdFederationUpstreams.CreateUsers の remarks / #633")]
        public void create_usersは空なら作り読めない値なら作らない(string value, bool expected)
        {
            Assert.Equal(expected, IdFederationUpstreams.CreateUsers(value));
        }

        /// <summary>上流の登録の印に従う。上流が分からなければ作らない</summary>
        [Fact]
        [Basis("設計：AccountLink.MayCreateUserOnIdFederation の remarks / #633")]
        public void 上流の印に従い上流が分からなければ作らない()
        {
            Assert.True(AccountLink.MayCreateUserOnIdFederation(new IdFederationUpstream()));
            Assert.True(AccountLink.MayCreateUserOnIdFederation(new IdFederationUpstream() { CreateUsers = true }));
            Assert.False(AccountLink.MayCreateUserOnIdFederation(new IdFederationUpstream() { CreateUsers = false }));
            Assert.False(AccountLink.MayCreateUserOnIdFederation(null));
        }

        /// <summary>設定の行は、行ごとの create_users に従う（書いていない行は作る）</summary>
        [Fact]
        [Basis("設計：IdFederationUpstream.CreateUsers の remarks / #633")]
        public void 設定の行は行ごとのcreate_usersに従う()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "IdFederationRedirectEndpoint", "https://rp.example/Account/IDFederationRedirectEndPoint" },
                { "IdFederationSaml2ResponseEndpoint", "https://rp.example/Account/IDFederationAssertionConsumerService" },
                { "IdFederationUpstreams:synced:protocol", "oidc" },
                { "IdFederationUpstreams:synced:authorize_endpoint", "https://op.example/authorize" },
                { "IdFederationUpstreams:synced:token_endpoint", "https://op.example/token" },
                { "IdFederationUpstreams:synced:userinfo_endpoint", "https://op.example/userinfo" },
                { "IdFederationUpstreams:synced:create_users", "false" },
                { "IdFederationUpstreams:open_saml2:protocol", "saml2" },
                { "IdFederationUpstreams:open_saml2:issuer", "https://idp.example" },
                { "IdFederationUpstreams:open_saml2:metadata_url", "https://idp.example/samlmetadata" }
            });

            Assert.False(IdFederationUpstreams.Get("synced").CreateUsers);
            Assert.True(IdFederationUpstreams.Get("open_saml2").CreateUsers);
        }

        /// <summary>単数キーの上流（OIDC・SAML2 の両方）は、IdFederationCreateUsers に従う</summary>
        /// <param name="value">IdFederationCreateUsers の値</param>
        /// <param name="expected">作るか</param>
        [Theory]
        [InlineData("", true)]
        [InlineData("false", false)]
        [Basis("設計：Config.IdFederationCreateUsers の remarks / #633")]
        public void 単数キーの上流はIdFederationCreateUsersに従う(string value, bool expected)
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "IdFederationCreateUsers", value },
                { "IdFederationRedirectEndpoint", "https://rp.example/Account/IDFederationRedirectEndPoint" },
                { "IdFederationAuthorizeEndpoint", "https://op.example/authorize" },
                { "IdFederationTokenEndpoint", "https://op.example/token" },
                { "IdFederationUserInfoEndpoint", "https://op.example/userinfo" },
                { "IdFederationSaml2ResponseEndpoint", "https://rp.example/Account/IDFederationAssertionConsumerService" },
                { "IdFederationSaml2IssuerId", "https://idp.example" },
                { "IdFederationSaml2MetadataUrl", "https://idp.example/samlmetadata" }
            });

            Assert.Equal(expected, IdFederationUpstreams.Get(IdFederationUpstreams.DefaultOidcKey).CreateUsers);
            Assert.Equal(expected, IdFederationUpstreams.Get(IdFederationUpstreams.DefaultSaml2Key).CreateUsers);
        }
    }
}
