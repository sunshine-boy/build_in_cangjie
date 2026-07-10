// ImageAttribute.cj — 自动翻译
// 源: org.bouncycastle.bcpg.attr.ImageAttribute
// 模块: bouncycastle::bcpg::attr

use bouncycastle::bcpg::UserAttributeSubpacket
use bouncycastle::bcpg::UserAttributeSubpacketTags
use std::io

class ImageAttribute {

    static public func toByteArray(imageType: Int64, imageData: Array<Int8>): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            bOut.write(0x10); bOut.write(0x00); bOut.write(0x01);
            bOut.write(imageType);
            bOut.write(ZEROES);
            bOut.write(imageData);
        }
    catch (IOException e)        {
            throw new RuntimeException("unable to encode to byte array!");
        }
    return bOut.toByteArray()
    }

    public func version(): Int64 {
    return version
    }

    public func getEncoding(): Int64 {
    return encoding
    }

    public func getImageData(): Array<Int8> {
    return imageData
    }

}