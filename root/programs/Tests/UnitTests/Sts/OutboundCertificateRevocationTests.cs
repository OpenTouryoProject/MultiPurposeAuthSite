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
//* クラス名        ：OutboundCertificateRevocationTests
//* クラス日本語名  ：OP が外へ出す要求で、相手の証明書の失効を確かめるかのテスト
//*
//* 作成者          ：玄人 幸道
//* 更新履歴        ：
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2027/01/01  玄人 幸道         新規作成（#618）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;

using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.Network;
using MultiPurposeAuthSite.Util.Sts;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `OutboundCertificateRevocation`（#618）。**要求先の分類ごとの設定で、その分類の HttpClient だけが失効を確かめる**
    /// </summary>
    /// <remarks>
    /// **handler の設定で、本当に失効した証明書の相手を断ることは、手で確かめた**（net48・.NET とも。失効した証明書を出す公開の検査用のサイトで。`14_TESTING.md` の #618）。
    /// **自動では測らない**（失効を確かめるには、OS が信頼する CA と、その CA が出す CRL・OCSP が要る）。
    /// ここでは、**各分類の HttpClient の handler に、その分類の設定が掛かっているか**を測る（handler は HttpClient の中にあるので、reflection で取り出す）。
    /// </remarks>
    public class OutboundCertificateRevocationTests
    {
        /// <summary>設定のキー（分類ごと）</summary>
        private static readonly string[] Keys = new string[]
        {
            "CheckCertificateRevocationForIdFederation",
            "CheckCertificateRevocationForClientRegisteredUrls",
            "CheckCertificateRevocationForBackChannelLogout",
            "CheckCertificateRevocationForExternalLogin"
        };

        /// <summary>`true` だけが確かめ、空・`false`・読めない値は確かめない</summary>
        /// <param name="value">設定の値</param>
        /// <param name="expected">確かめるか</param>
        [Theory]
        [Basis("#618（設計：OutboundCertificateRevocation の remarks）")]
        [InlineData(null, false)]
        [InlineData("", false)]
        [InlineData("false", false)]
        [InlineData("1", false)]
        [InlineData("yes", false)]
        [InlineData("true", true)]
        [InlineData(" TRUE ", true)]
        public void trueだけが確かめる(string value, bool expected)
        {
            Assert.Equal(expected, OutboundCertificateRevocation.Parse(value));
        }

        /// <summary>設定が無ければ、どの分類の HttpClient も確かめない（以前の振る舞い）</summary>
        [Fact]
        [Basis("#618（設計：OutboundCertificateRevocation の remarks。既定は確かめない）")]
        public void 設定が無ければどの分類も確かめない()
        {
            try
            {
                TestConfig.Set(new Dictionary<string, string>());

                Assert.Equal(new bool[] { false, false, false, false, false }, OutboundCertificateRevocationTests.Measure());
            }
            finally
            {
                TestConfig.Set(new Dictionary<string, string>());
            }
        }

        /// <summary>ある分類の設定を true にすると、その分類の HttpClient だけが確かめる</summary>
        /// <param name="index">設定のキーの番号</param>
        [Theory]
        [Basis("#618（設計：OutboundCertificateRevocation の remarks の表）")]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        public void その分類のHttpClientだけが確かめる(int index)
        {
            try
            {
                TestConfig.Set(new Dictionary<string, string>() { { OutboundCertificateRevocationTests.Keys[index], "true" } });

                bool[] actual = OutboundCertificateRevocationTests.Measure();

                //  測る順：ID 連携（Helper）・RP が登録した URL・Back-Channel Logout・外部ログイン・WebAPIHelper（外部ログインの設定）
                bool[] expected = new bool[]
                {
                    index == 0, index == 1, index == 2, index == 3, index == 3
                };

                Assert.Equal(expected, actual);
            }
            finally
            {
                TestConfig.Set(new Dictionary<string, string>());
            }
        }

        /// <summary>各分類の HttpClient（handler）が、失効を確かめるかを測る</summary>
        /// <returns>ID 連携・RP が登録した URL・Back-Channel Logout・外部ログイン・WebAPIHelper の順</returns>
        private static bool[] Measure()
        {
            return new bool[]
            {
                OutboundCertificateRevocationTests.Checks(OutboundCertificateRevocationTests.HandlerOf(
                    OutboundCertificateRevocationTests.InvokePrivate<HttpClient>(
                        RuntimeHelpers.GetUninitializedObject(typeof(Helper)), "HttpClientBuilder", EnumProxyType.None))),
                OutboundCertificateRevocationTests.Checks(OutboundCertificateRevocationTests.HandlerOf(
                    OutboundCertificateRevocationTests.InvokePrivate<HttpClient>(typeof(OutboundUrlPolicy), "CreateHttpClient"))),
                OutboundCertificateRevocationTests.Checks(OutboundCertificateRevocationTests.HandlerOf(
                    OutboundCertificateRevocationTests.InvokePrivate<HttpClient>(typeof(BackChannelLogout), "CreateHttpClient"))),
                OutboundCertificateRevocationTests.Checks(OutboundCertificateRevocation.CreateExternalLoginHandler()),
                OutboundCertificateRevocationTests.Checks(OutboundCertificateRevocationTests.HandlerOf(
                    OutboundCertificateRevocationTests.InvokePrivate<HttpClient>(
                        RuntimeHelpers.GetUninitializedObject(typeof(WebAPIHelper)), "HttpClientBuilder", EnumProxyType.None)))
            };
        }

        /// <summary>private のメソッドを呼ぶ</summary>
        /// <typeparam name="T">戻り値の型</typeparam>
        /// <param name="target">インスタンス、または static のときは型</param>
        /// <param name="name">メソッド名</param>
        /// <param name="args">引数</param>
        /// <returns>戻り値</returns>
        private static T InvokePrivate<T>(object target, string name, params object[] args)
        {
            Type type = target as Type ?? target.GetType();
            object instance = target is Type ? null : target;

            MethodInfo method = type.GetMethod(name,
                BindingFlags.NonPublic | (instance == null ? BindingFlags.Static : BindingFlags.Instance));

            Assert.NotNull(method);

            return (T)method.Invoke(instance, args);
        }

        /// <summary>HttpClient の handler を取り出す</summary>
        /// <param name="client">HttpClient</param>
        /// <returns>handler</returns>
        private static HttpMessageHandler HandlerOf(HttpClient client)
        {
            FieldInfo field = typeof(HttpMessageInvoker).GetField("_handler", BindingFlags.NonPublic | BindingFlags.Instance);

            Assert.NotNull(field);

            return (HttpMessageHandler)field.GetValue(client);
        }

        /// <summary>handler が失効を確かめるか</summary>
        /// <param name="handler">handler</param>
        /// <returns>確かめるか</returns>
        private static bool Checks(HttpMessageHandler handler)
        {
            switch (handler)
            {
                case HttpClientHandler h:
                    return h.CheckCertificateRevocationList;
                case SocketsHttpHandler s:
                    return s.SslOptions.CertificateRevocationCheckMode != X509RevocationMode.NoCheck;
                default:
                    throw new InvalidOperationException("知らない handler：" + handler?.GetType().FullName);
            }
        }
    }
}
