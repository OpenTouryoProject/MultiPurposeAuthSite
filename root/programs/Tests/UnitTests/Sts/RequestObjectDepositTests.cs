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
//* クラス名        ：RequestObjectDepositTests
//* クラス日本語名  ：預ける要求の数の上限（RequestObjectProvider.DepositRetryAfterSeconds）と /ros のレート制限の単体テスト
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/10  玄人 幸道         新規作成（#511）
//*  2026/12/10  玄人 幸道         預ける要求 1 件の大きさの上限（IsWithinMaxLength・RequestObjectMaxLength）を足した（#513）
//**********************************************************************************

using System;
using System.Collections.Generic;

using MultiPurposeAuthSite.Extensions.Sts;
using MultiPurposeAuthSite.Util.Sts;

using Xunit;

namespace MultiPurposeAuthSite.Tests.Unit.Sts
{
    /// <summary>
    /// `RequestObjectProvider` の預け入れの上限と、`RateLimitProvider` の `/ros`（E2E の `RT-511.1` は、埋めると 503 になることを、
    /// 小さい上限で単独で回して測る。ここでは、境目・数えないキー・既定の通しで測れない `/ros` のレート制限の対象を測る）
    /// </summary>
    public class RequestObjectDepositTests : IDisposable
    {
        /// <summary>設定を戻す</summary>
        public void Dispose()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
        }

        /// <summary>預けた要求のキー（GUID の N の形）だけを数え、CIBA の jti の記録（ciba:）は数えない</summary>
        [Fact]
        [Basis("設計：RequestObjectProvider.IsDepositKey の XML コメント（ほかの記録のキーは : を含む） / #511")]
        public void 預けた要求のキーだけを数える()
        {
            Assert.True(RequestObjectProvider.IsDepositKey(Guid.NewGuid().ToString("N")));
            Assert.False(RequestObjectProvider.IsDepositKey("ciba:abc"));
            Assert.False(RequestObjectProvider.IsDepositKey(""));
            Assert.False(RequestObjectProvider.IsDepositKey(null));
        }

        /// <summary>上限に当たったら待つ秒数を返し（60 秒と期限の短いほう）、当たらなければ null。0 以下は上限なし</summary>
        [Fact]
        [Basis("設計：RequestObjectProvider.RetryAfterFor の XML コメント / Config.RequestObjectMaxCount の XML コメント（0 以下は上限なし） / #511")]
        public void 上限の境目と待つ秒数()
        {
            TimeSpan expire = TimeSpan.FromSeconds(300);

            Assert.Null(RequestObjectProvider.RetryAfterFor(9, 10, expire));
            Assert.Equal(60, RequestObjectProvider.RetryAfterFor(10, 10, expire));
            Assert.Equal(60, RequestObjectProvider.RetryAfterFor(11, 10, expire));

            //  **期限が 60 秒より短ければ、期限まで**（それより長く待たせない）。
            Assert.Equal(30, RequestObjectProvider.RetryAfterFor(10, 10, TimeSpan.FromSeconds(30)));

            //  **0 以下は上限なし**（#511 より前と同じ）。
            Assert.Null(RequestObjectProvider.RetryAfterFor(1000000, 0, expire));
            Assert.Null(RequestObjectProvider.RetryAfterFor(1000000, -1, expire));
        }

        /// <summary>mem の保管で、期限の内の預けた要求を数えて断り、CIBA の jti の記録は数えない</summary>
        [Fact]
        [Basis("設計：RequestObjectProvider.DepositRetryAfterSeconds の XML コメント（全体の件数。CIBA の jti は数えない） / #511")]
        public void memの保管で預けた要求を数えて断る()
        {
            TestConfig.Set(new Dictionary<string, string>()
            {
                { "UserStoreType", "mem" },
                { "RequestObjectExpireTimeSpanFromSeconds", "300" },
                { "RequestObjectMaxCount", "0" }
            });

            long before = RequestObjectProvider.CountLiveDeposits();
            List<string> keys = new List<string>();

            try
            {
                for (int i = 0; i < 3; i++)
                {
                    string urn = Guid.NewGuid().ToString("N");
                    keys.Add(urn);
                    RequestObjectProvider.Create(urn, "{}");
                }

                string ciba = "ciba:" + Guid.NewGuid().ToString("N").Substring(0, 16);
                keys.Add(ciba);
                RequestObjectProvider.Create(ciba, "jti");

                Assert.Equal(before + 3, RequestObjectProvider.CountLiveDeposits());

                //  **上限なし**（0）なら断らない。
                Assert.Null(RequestObjectProvider.DepositRetryAfterSeconds());

                //  **上限に当たっていれば断る**（CIBA の記録は数えないので、預けた要求の数で決まる）。
                TestConfig.Set(new Dictionary<string, string>()
                {
                    { "UserStoreType", "mem" },
                    { "RequestObjectExpireTimeSpanFromSeconds", "300" },
                    { "RequestObjectMaxCount", (before + 3).ToString() }
                });

                Assert.Equal(60, RequestObjectProvider.DepositRetryAfterSeconds());

                TestConfig.Set(new Dictionary<string, string>()
                {
                    { "UserStoreType", "mem" },
                    { "RequestObjectExpireTimeSpanFromSeconds", "300" },
                    { "RequestObjectMaxCount", (before + 4).ToString() }
                });

                Assert.Null(RequestObjectProvider.DepositRetryAfterSeconds());
            }
            finally
            {
                foreach (string key in keys)
                {
                    RequestObjectProvider.Delete(key);
                }
            }
        }

        /// <summary>RequestObjectMaxCount は、未設定・数でない値なら 10000 件</summary>
        [Fact]
        [Basis("設計：Config.RequestObjectMaxCount の XML コメント / #511")]
        public void 上限の既定は10000件()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
            Assert.Equal(10000, MultiPurposeAuthSite.Co.Config.RequestObjectMaxCount);

            TestConfig.Set(new Dictionary<string, string>() { { "RequestObjectMaxCount", "abc" } });
            Assert.Equal(10000, MultiPurposeAuthSite.Co.Config.RequestObjectMaxCount);

            TestConfig.Set(new Dictionary<string, string>() { { "RequestObjectMaxCount", "0" } });
            Assert.Equal(0, MultiPurposeAuthSite.Co.Config.RequestObjectMaxCount);
        }

        /// <summary>預ける要求 1 件の大きさの上限の境目と既定値（#513）</summary>
        [Fact]
        [Basis("設計：RequestObjectProvider.IsWithinMaxLength の XML コメント / Config.RequestObjectMaxLength の XML コメント（既定 65536 文字、0 以下は上限なし） / #513")]
        public void 一件の大きさの上限の境目と既定()
        {
            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" } });
            Assert.Equal(65536, MultiPurposeAuthSite.Co.Config.RequestObjectMaxLength);
            Assert.True(RequestObjectProvider.IsWithinMaxLength(new string('a', 65536)));
            Assert.False(RequestObjectProvider.IsWithinMaxLength(new string('a', 65537)));

            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" }, { "RequestObjectMaxLength", "10" } });
            Assert.True(RequestObjectProvider.IsWithinMaxLength(new string('a', 10)));
            Assert.False(RequestObjectProvider.IsWithinMaxLength(new string('a', 11)));
            Assert.True(RequestObjectProvider.IsWithinMaxLength(null));

            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" }, { "RequestObjectMaxLength", "0" } });
            Assert.True(RequestObjectProvider.IsWithinMaxLength(new string('a', 100000)));

            TestConfig.Set(new Dictionary<string, string>() { { "UserStoreType", "mem" }, { "RequestObjectMaxLength", "abc" } });
            Assert.Equal(65536, MultiPurposeAuthSite.Co.Config.RequestObjectMaxLength);
        }

        /// <summary>/ros は、/par と同じく口ごとのレート制限の対象</summary>
        [Fact]
        [Basis("設計：RateLimitProvider の対象の口の一覧（/ros は送信元ごとに数える） / #511")]
        public void rosはレート制限の対象()
        {
            Assert.True(RateLimitProvider.IsLimitedPath("/par"));
            Assert.True(RateLimitProvider.IsLimitedPath("/ros"));
        }
    }
}
