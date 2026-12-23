package com.startips.xmusic.sdk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class XmusicSdkJvmSmokeTest {

    private class MockHostHttp : NativeHttpClient {
        override fun execute(request: NativeHttpRequest): NativeHttpResponse {
            return when {
                request.url.contains("hotword") -> NativeHttpResponse(
                    statusCode = 200u,
                    statusMessage = "OK",
                    headers = emptyList(),
                    body = """{"status":"ok","tagvalue":[{"key":"晴天"},{"key":"夜曲"}]}""".toByteArray(),
                    finalUrl = request.url,
                )
                request.url.contains("music.example.test/resolve") -> NativeHttpResponse(
                    statusCode = 200u,
                    statusMessage = "OK",
                    headers = listOf(NativeHttpHeader("Content-Type", "application/json")),
                    body = """{"url":"https://cdn.example.test/song.flac"}""".toByteArray(),
                    finalUrl = request.url,
                )
                else -> NativeHttpResponse(
                    statusCode = 404u,
                    statusMessage = "Not Found",
                    headers = emptyList(),
                    body = ByteArray(0),
                    finalUrl = request.url,
                )
            }
        }
    }

    @Test
    fun nativeSdkLoadsWasmAndRunsUserApiOverJna() {
        assertEquals(1u, protocolAbiVersion())
        assertTrue(sdkCoreVersion().isNotBlank())
        assertTrue(defaultHotUpdateManifestUrl().startsWith("https://"))

        val sdk = NativeXmusicSdk(
            http = MockHostHttp(),
            config = NativeSdkConfig(
                cacheDir = null,
                hotUpdatePublicKeyB64 = null,
                hotUpdateManifestUrl = null,
            ),
        )
        assertEquals(listOf("wy", "kw", "tx", "kg", "mg"), sdk.orderedSources())

        val bundleInfo = sdk.currentSourcesInfo()
        assertTrue(bundleInfo.isBuiltin)
        assertEquals(1u, bundleInfo.abiVersion)
        assertTrue(bundleInfo.sha256.length == 64)

        val hot = sdk.getHotSearch("kw")
        assertEquals(listOf("晴天", "夜曲"), hot)

        val script = """
            /**
             * @name TestSource
             * @description JNA smoke script
             * @version 1.0.0
             * @author Xmusic
             * @homepage https://example.test
             */
            const { EVENT_NAMES, on, send, request } = globalThis.lx;
            on(EVENT_NAMES.request, ({ source, action, info }) => {
              return new Promise((resolve, reject) => {
                request('https://music.example.test/resolve', { method: 'get' }, (err, resp, body) => {
                  if (err) return reject(err);
                  resolve(body.url);
                });
              });
            });
            send(EVENT_NAMES.inited, {
              openDevTools: false,
              sources: { wy: { name: 'wy', type: 'music', actions: ['musicUrl'], qualitys: ['128k', '320k', 'flac'] } }
            });
        """.trimIndent()

        val parsed = parseUserApiScriptHeader(script)
        assertNotNull(parsed)
        assertEquals("TestSource", parsed!!.name)

        val status = sdk.userApiLoadScript(
            NativeUserApiScriptInfo(
                id = "test_src",
                name = parsed.name,
                description = parsed.description,
                version = parsed.version,
                author = parsed.author,
                homepage = parsed.homepage,
                script = script,
            ),
            5000u,
        )
        assertTrue(status is NativeUserApiStatus.Ready)

        val resolved = sdk.userApiResolveMusicUrl(
            NativeMusicTrack(
                id = "wy_12345",
                source = "wy",
                songId = "12345",
                name = "晴天",
                singer = "周杰伦",
                albumName = "叶惠美",
                albumId = "1",
                interval = "04:29",
                durationSec = 269.0,
                img = null,
                qualities = listOf(NativeQualityInfo("flac", "30MB", null)),
                hash = null,
                strMediaMid = null,
                albumMid = null,
                txSongId = null,
                copyrightId = null,
                lrcUrl = null,
                mrcUrl = null,
                trcUrl = null,
            ),
            "flac",
            false,
        )
        assertEquals("https://cdn.example.test/song.flac", resolved.url)
        assertEquals("flac", resolved.actualQuality)

        sdk.userApiUnloadScript()
        sdk.close()
    }
}
