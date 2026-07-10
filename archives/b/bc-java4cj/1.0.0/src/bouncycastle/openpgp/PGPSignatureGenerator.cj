// PGPSignatureGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSignatureGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::MPInteger
use bouncycastle::bcpg::OnePassSignaturePacket
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SignaturePacket
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::bcpg::UserAttributeSubpacket
use bouncycastle::bcpg::sig::IssuerKeyID
use bouncycastle::bcpg::sig::SignatureCreationTime
use bouncycastle::openpgp::operator::PGPContentSigner
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::util::Strings
use std::collection
use std::io
use std::math
use std::security

class PGPSignatureGenerator {

    public func initSign(signatureType: Int64, key: PGPPrivateKey) {
    contentSigner = contentSignerBuilder.build(signatureType, key)
    sigOut = contentSigner.getOutputStream()
    sigType = contentSigner.getType()
    lastb = 0
    if (providedKeyAlgorithm >= 0 && providedKeyAlgorithm != contentSigner.getKeyAlgorithm())        {
            throw new PGPException("key algorithm mismatch") {
    }
    }

    public func init(signatureType: Int64, key: PGPPrivateKey) {
    contentSigner = contentSignerBuilder.build(signatureType, key)
    sigOut = contentSigner.getOutputStream()
    sigType = contentSigner.getType()
    lastb = 0
    if (providedKeyAlgorithm >= 0 && providedKeyAlgorithm != contentSigner.getKeyAlgorithm())        {
            throw new PGPException("key algorithm mismatch") {
    }
    }

    public func update(b: Int8) {
    if (sigType == PGPSignature.CANONICAL_TEXT_DOCUMENT)        {
            if (b == '\r')
            {
                byteUpdate((byte)'\r');
                byteUpdate((byte)'\n');
            }
            else if (b == '\n')
            {
                if (lastb != '\r')
                {
                    byteUpdate((byte)'\r');
                    byteUpdate((byte)'\n');
                }
            }
            else
            {
                byteUpdate(b) {
        ;
            }
            
            lastb = b
    }
    else        {
            byteUpdate(b);
        }
    }

    public func byteUpdate(b: Int8) {
    try        {
            sigOut.write(b);
        }
    catch (IOException e)        {
            throw new PGPSignatureException(e.getMessage(), e);
        }
    }

    public func blockUpdate(block: Array<Int8>, off: Int64, len: Int64) {
    try        {
            sigOut.write(block, off, len);
        }
    catch (IOException e)        {
            throw new PGPSignatureException(e.getMessage(), e);
        }
    }

    public func setHashedSubpackets(hashedPcks: PGPSignatureSubpacketVector) {
    if (hashedPcks == null) {
        hashed = new SignatureSubpacket[0];
            return
    }
    hashed = hashedPcks.toSubpacketArray()
    }

    public func setUnhashedSubpackets(unhashedPcks: PGPSignatureSubpacketVector) {
    if (unhashedPcks == null) {
        unhashed = new SignatureSubpacket[0];
            return
    }
    unhashed = unhashedPcks.toSubpacketArray()
    }

    public func generateOnePassVersion(isNested: Bool): PGPOnePassSignature {
    return new PGPOnePassSignature(new OnePassSignaturePacket(sigType, contentSigner.getHashAlgorithm(), contentSigner.getKeyAlgorithm(), contentSigner.getKeyID(), isNested))
    }

    public func generate(): PGPSignature {
    var sigValues: Array<MPInteger>
    let version: Int64 = 4
    let sOut: ByteArrayOutputStream = ByteArrayOutputStream()
    SignatureSubpacket[]    hPkts, unhPkts
    if (!packetPresent(hashed, SignatureSubpacketTags.CREATION_TIME))        {
            hPkts = insertSubpacket(hashed, new SignatureCreationTime(false, DateTime.now())) {
    }
    else        {
            hPkts = hashed;
        }
    if (!packetPresent(hashed, SignatureSubpacketTags.ISSUER_KEY_ID) && !packetPresent(unhashed, SignatureSubpacketTags.ISSUER_KEY_ID))        {
            unhPkts = insertSubpacket(unhashed, new IssuerKeyID(false, contentSigner.getKeyID())) {
    }
    else        {
            unhPkts = unhashed;
        }
    try        {
            sOut.write((byte)version);
            sOut.write((byte)sigType);
            sOut.write((byte)contentSigner.getKeyAlgorithm());
            sOut.write((byte)contentSigner.getHashAlgorithm());
            
            ByteArrayOutputStream    hOut = new ByteArrayOutputStream();
            
            for (int i = 0; i != hPkts.size; i++)
            {
                hPkts[i].encode(hOut);
            }
                
            byte[]                            data = hOut.toByteArray();
    
            sOut.write((byte)(data.size >> 8));
            sOut.write((byte)data.size);
            sOut.write(data);
        }
    catch (IOException e)        {
            throw new PGPException("exception encoding hashed data.", e);
        }
    let hData: Array<Int8> = sOut.toByteArray()
    sOut.write((byte)version)
    sOut.write((byte)0xff)
    sOut.write((byte)(hData.size >> 24))
    sOut.write((byte)(hData.size >> 16))
    sOut.write((byte)(hData.size >> 8))
    sOut.write((byte)(hData.size))
    let trailer: Array<Int8> = sOut.toByteArray()
    blockUpdate(trailer, 0, trailer.size)
    if (contentSigner.getKeyAlgorithm() == PublicKeyAlgorithmTags.RSA_SIGN            || contentSigner.getKeyAlgorithm() == PublicKeyAlgorithmTags.RSA_GENERAL)    // an RSA signature        {
            sigValues = new MPInteger[1];
            sigValues[0] = new MPInteger(BigInt(1, contentSigner.getSignature())) {
    }
    else        {   
            sigValues = PGPUtil.dsaSigToMpi(contentSigner.getSignature());
        }
    let digest: Array<Int8> = contentSigner.getDigest()
    let fingerPrint: Array<Int8> = Array<Int8>(2)
    fingerPrint[0] = digest[0]
    fingerPrint[1] = digest[1]
    return new PGPSignature(new SignaturePacket(sigType, contentSigner.getKeyID(), contentSigner.getKeyAlgorithm(), contentSigner.getHashAlgorithm(), hPkts, unhPkts, fingerPrint, sigValues))
    }

    public func generateCertification(id: String, pubKey: PGPPublicKey): PGPSignature {
    updateWithPublicKey(pubKey)
    //
    //
    // hash in the id
    //
    n the id      //        updateWithIdData(0xb4, Strings.toUTF8ByteArray(id))
    return this.generate()
    }

    public func getEncodedPublicKey(pubKey: PGPPublicKey): Array<Int8> {
    var keyBytes: Array<Int8>
    try        {
            keyBytes = pubKey.publicPk.getEncodedContents();
        }
    catch (IOException e)        {
            throw new PGPException("exception preparing key.", e);
        }
    return keyBytes
    }

    public func packetPresent(packets: Array<SignatureSubpacket>, type: Int64): Bool {
    var i = 0
    while (i != packets.size) {
        if (packets[i].getType() == type) {
            return true
        }
        i++
    }
    return false
    }

    public func insertSubpacket(packets: Array<SignatureSubpacket>, subpacket: SignatureSubpacket): Array<SignatureSubpacket> {
    let tmp: Array<SignatureSubpacket> = Array<SignatureSubpacket>(packets.size + 1)
    tmp[0] = subpacket
    Array::copyOf(packets,  packets.size)
    return tmp
    }

    public func updateWithIdData(header: Int64, idBytes: Array<Int8>) {
    this.update((byte)header)
    this.update((byte)(idBytes.size >> 24))
    this.update((byte)(idBytes.size >> 16))
    this.update((byte)(idBytes.size >> 8))
    this.update((byte)(idBytes.size))
    this.update(idBytes)
    }

    public func updateWithPublicKey(key: PGPPublicKey) {
    let keyBytes: Array<Int8> = getEncodedPublicKey(key)
    this.update((byte)0x99)
    this.update((byte)(keyBytes.size >> 8))
    this.update((byte)(keyBytes.size))
    this.update(keyBytes)
    }

}