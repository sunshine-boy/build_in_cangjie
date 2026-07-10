// SimulatedTlsSRPIdentityManager.cj — 自动翻译
// 源: org.bouncycastle.tls.SimulatedTlsSRPIdentityManager
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::SRP6Group
use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsMAC
use bouncycastle::tls::crypto::TlsSRP6VerifierGenerator
use bouncycastle::tls::crypto::TlsSRPConfig
use bouncycastle::util::Strings
use std::io
use std::math

class SimulatedTlsSRPIdentityManager {

    static public func getRFC5054Default(crypto: TlsCrypto, group: SRP6Group, seedKey: Array<Int8>): SimulatedTlsSRPIdentityManager {
    let mac: TlsMAC = crypto.createHMAC(MACAlgorithm.hmac_sha1)
    mac.setKey(seedKey, 0, seedKey.size)
    let srpConfig: TlsSRPConfig = TlsSRPConfig()
    srpConfig.setExplicitNG(new BigInteger[]{ group.getN(), group.getG() }
    )
    return new SimulatedTlsSRPIdentityManager(group, crypto.createSRP6VerifierGenerator(srpConfig), mac)
    }

    public func getLoginParameters(identity: Array<Int8>): TlsSRPLoginParameters {
    mac.update(PREFIX_SALT, 0, PREFIX_SALT.size)
    mac.update(identity, 0, identity.size)
    let salt: Array<Int8> = mac.calculateMAC()
    mac.update(PREFIX_PASSWORD, 0, PREFIX_PASSWORD.size)
    mac.update(identity, 0, identity.size)
    let password: Array<Int8> = mac.calculateMAC()
    let verifier: BigInt = verifierGenerator.generateVerifier(salt, identity, password)
    let srpConfig: TlsSRPConfig = TlsSRPConfig()
    srpConfig.setExplicitNG(new BigInteger[]{ group.getN(), group.getG() }
    )
    return TlsSRPLoginParameters(identity, srpConfig, verifier, salt)
    }

}