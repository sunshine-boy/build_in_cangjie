// BcTlsSRP6Server.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsSRP6Server
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::agreement::srp::SRP6Server
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsSRP6Server
use std::io
use std::math

class BcTlsSRP6Server {

    public func generateServerCredentials(): BigInt {
    return srp6Server.generateServerCredentials()
    }

    public func calculateSecret(clientA: BigInt): BigInt {
    try        {
            return srp6Server.calculateSecret(clientA);
        }
    catch (CryptoException e)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
        }
    }

}