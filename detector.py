# importing the zipfile
import zipfile

filename = "samples/com.shifenmiao.app_159.apk"
# opening the samples zip
def openfile(filename):
    with zipfile.ZipFile(filename, "r") as myzip:
        zipname = myzip.namelist()
    dex_files = []
    for name in zipname:
        if name.startswith("classes")  and  name.endswith(".dex"):
            dex_files.append(name)
    return dex_files

# opens the APK, reads the bytes
def detect_sdks(filename):
    apk_files = openfile(filename)
    with zipfile.ZipFile(filename, "r") as read_bytes:
        for name in apk_files:
            byte_names = read_bytes.read(name)
            print(name, len(byte_names))

print(detect_sdks(filename))