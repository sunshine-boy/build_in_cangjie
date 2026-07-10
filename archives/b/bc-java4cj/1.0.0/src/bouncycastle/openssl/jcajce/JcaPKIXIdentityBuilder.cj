// JcaPKIXIdentityBuilder.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.JcaPKIXIdentityBuilder
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::jcajce::JcaX509CertificateConverter
use bouncycastle::openssl::PEMParser
use bouncycastle::pkix::jcajce::JcaPKIXIdentity
use std::collection
use std::io
use std::security

class JcaPKIXIdentityBuilder {

    public func setProvider(provider: Provider): JcaPKIXIdentityBuilder {
    this.certConverter = certConverter.setProvider(provider)
    this.provider = provider
    this.providerName = null
    return this
    }

    public func setPassword(password: Array<Rune>): JcaPKIXIdentityBuilder {
    this.password = password
    return this
    }

    public func build(keyFile: File, certificateFile: File): JcaPKIXIdentity {
    checkFile(keyFile)
    checkFile(certificateFile)
    let keyStream: FileInputStream = FileInputStream(keyFile)
    let certificateStream: FileInputStream = FileInputStream(certificateFile)
    let rv: JcaPKIXIdentity = build(keyStream, certificateStream)
    keyStream.close()
    certificateStream.close()
    return rv
    }

    public func checkFile(file: File) {
    if (!file.canRead())        {
            if (file.exists())
            {
                throw new IOException("Unable to open file " + file.path + " for reading.");
            }
            throw new FileNotFoundException("Unable to open " + file.path + ": it does not exist.") {
    }
    }

}