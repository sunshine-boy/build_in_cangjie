// BcTlsSRP6Client.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsSRP6Client
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::agreement::srp::SRP6Client
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsSRP6Client
use std::math

class BcTlsSRP6Client {

    public func calculateSecret(serverB: BigInt): BigInt {
    try        {
            return srp6Client.calculateSecret(serverB);
        }
    catch (CryptoException e)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
        }
    }

    public func generateClientCredentials(srpSalt: Array<Int8>, identity: Array<Int8>, password: Array<Int8>): BigInt {
    return srp6Client.generateClientCredentials(srpSalt, identity, password)
    }

}