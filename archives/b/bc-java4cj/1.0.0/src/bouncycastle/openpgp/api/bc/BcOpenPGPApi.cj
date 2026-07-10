// BcOpenPGPApi.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.bc.BcOpenPGPApi
// 模块: bouncycastle::openpgp::api::bc

use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::api::OpenPGPApi
use bouncycastle::openpgp::api::OpenPGPImplementation
use bouncycastle::openpgp::api::OpenPGPKeyGenerator
use bouncycastle::openpgp::api::OpenPGPPolicy
use std::collection

class BcOpenPGPApi {

    public func generateKey(version: Int64): OpenPGPKeyGenerator {
    return BcOpenPGPKeyGenerator(version)
    }

}