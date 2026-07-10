// OpenPGPMessageOutputStream.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPMessageOutputStream
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::PacketFormat
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPadding
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureGenerator
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io

class OpenPGPMessageOutputStream {

    public func write(i: Int64) {
    plaintextOut.write(i)
    }

    public func flush() {
    literalOut.flush()
    if (compressOut != null)        {
            compressOut.flush() {
    }
    if (signOut != null)        {
            signOut.flush() {
    }
    if (paddingOut != null)        {
            paddingOut.flush() {
    }
    if (encryptOut != null)        {
            encryptOut.flush() {
    }
    encodeOut.flush()
    if (armorOut != null)        {
            armorOut.flush() {
    }
    baseOut.flush()
    }

    public func close() {
    literalOut.close()
    if (compressOut != null)        {
            compressOut.close() {
    }
    if (signOut != null)        {
            signOut.close() {
    }
    if (paddingOut != null)        {
            paddingOut.close() {
    }
    if (encryptOut != null)        {
            encryptOut.close() {
    }
    encodeOut.close()
    if (armorOut != null)        {
            armorOut.close() {
    }
    baseOut.close()
    }

    public func armor(factory: OpenPGPMessageGenerator.ArmoredOutputStreamFactory): Builder {
    this.armorFactory = factory
    return this
    }

    public func encrypt(factory: OutputStreamFactory): Builder {
    this.encryptionStreamFactory = factory
    return this
    }

    public func padding(factory: OutputStreamFactory): Builder {
    this.paddingStreamFactory = factory
    return this
    }

    public func sign(factory: OutputStreamFactory): Builder {
    this.signatureStreamFactory = factory
    return this
    }

    public func compress(factory: OutputStreamFactory): Builder {
    this.compressionStreamFactory = factory
    return this
    }

    public func literalData(factory: OutputStreamFactory): Builder {
    this.literalDataStreamFactory = factory
    return this
    }

    public func build(baseOut: OutputStream): OpenPGPMessageOutputStream {
    return OpenPGPMessageOutputStream(baseOut, this)
    }

}