// JcaOpenPGPApi.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.jcajce.JcaOpenPGPApi
// 模块: bouncycastle::openpgp::api::jcajce

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::api::OpenPGPApi
use bouncycastle::openpgp::api::OpenPGPKeyGenerator
use bouncycastle::openpgp::api::OpenPGPPolicy
use std::collection
use std::security

class JcaOpenPGPApi {

    public func generateKey(version: Int64): OpenPGPKeyGenerator {
    return JcaOpenPGPKeyGenerator(version, provider)
    }

}