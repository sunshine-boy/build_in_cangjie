// FirstBlob.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.FirstBlob
// 模块: bouncycastle::gpg::keybox

use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex
use std::io

class FirstBlob {

    public func getHeaderFlags(): Int64 {
    return headerFlags
    }

    public func getFileCreatedAt(): Int64 {
    return fileCreatedAt
    }

    public func getLastMaintenanceRun(): Int64 {
    return lastMaintenanceRun
    }

}