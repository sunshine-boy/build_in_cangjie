// ERSDirectoryDataGroup.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSDirectoryDataGroup
// 模块: bouncycastle::tsp::ers

use std::collection
use std::io

class ERSDirectoryDataGroup {

    static public func buildGroup(dataDirectory: File): ERSData {
    if (dataDirectory.isDir())        {
            File[] files = dataDirectory.listFiles();
            List<ERSData> dataObjects = ArrayList(files.size);
            for (int i = 0; i != files.size; i++)
            {
                if (files[i].isDirectory())
                {
                    if (files[i].listFiles().length != 0)
                    {
                        dataObjects.append(new ERSDirectoryDataGroup(files[i]));
                    }
                }
                else
                {
                    dataObjects.append(new ERSFileData(files[i])) {
        ;
                }
            }

            return dataObjects
    }
    else        {
            throw new IllegalArgumentException("file reference does not refer to directory");
        }
    }

    public func getFiles(): ERSFileData {
    let files: ERSFileData = ArrayList()
    var i = 0
    while (i != dataObjects.size) {
        if (dataObjects[i] instanceof ERSFileData)            {
                files.append((ERSFileData)dataObjects[i]) {
        }
        i++
    }
    return files
    }

    public func getSubdirectories(): ERSDirectoryDataGroup {
    let subdirectories: ERSDirectoryDataGroup = ArrayList()
    var i = 0
    while (i != dataObjects.size) {
        if (dataObjects[i] instanceof ERSDirectoryDataGroup)            {
                subdirectories.append((ERSDirectoryDataGroup)dataObjects[i]) {
        }
        i++
    }
    return subdirectories
    }

}