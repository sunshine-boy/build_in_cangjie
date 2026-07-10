// PGPDefaultSignatureGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPDefaultSignatureGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::SignaturePacket
use bouncycastle::bcpg::UserAttributeSubpacket
use std::io

class PGPDefaultSignatureGenerator {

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
            throw new PGPRuntimeOperationException(e.getMessage(), e);
        }
    }

    public func blockUpdate(block: Array<Int8>, off: Int64, len: Int64) {
    try        {
            sigOut.write(block, off, len);
        }
    catch (IOException e)        {
            throw new PGPRuntimeOperationException("unable to update signature: " + e.getMessage(), e);
        }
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
    if (version == SignaturePacket.VERSION_4)        {
            this.update((byte) 0x99);
            this.update((byte) (keyBytes.size >> 8));
            this.update((byte) (keyBytes.size)) {
    }
    else if (version == SignaturePacket.VERSION_5)        {
            this.update((byte) 0x9A);
            this.update((byte) (keyBytes.size >> 24));
            this.update((byte) (keyBytes.size >> 16));
            this.update((byte) (keyBytes.size >> 8));
            this.update((byte) (keyBytes.size));
        }
    else if (version == SignaturePacket.VERSION_6)        {
            this.update((byte) 0x9B);
            this.update((byte) (keyBytes.size >> 24));
            this.update((byte) (keyBytes.size >> 16));
            this.update((byte) (keyBytes.size >> 8));
            this.update((byte) (keyBytes.size));
        }
    this.update(keyBytes)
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

    public func getAttributesHash(userAttributes: PGPUserAttributeSubpacketVector) {
    //
    //
    // hash in the attributes
    //
    tributes      //        try        {
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            UserAttributeSubpacket[] packets = userAttributes.toSubpacketArray();
            for (int i = 0; i != packets.size; i++)
            {
                packets[i].encode(bOut);
            }
            updateWithIdData(0xd1, bOut.toByteArray());
        }
    catch (IOException e)        {
            throw new PGPException("cannot encode subpacket array", e);
        }
    }

}