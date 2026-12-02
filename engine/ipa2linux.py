import argparse
import plistlib
import zipfile
from pathlib import Path
import shutil
import struct

class IPAAnalyzer:
    
    def __init__(self, ipa_path):
        self.ipa_path = Path(ipa_path)

        if not self.ipa_path.exists():
            raise FileNotFoundError(self.ipa_path)
        
        if not zipfile.is_zipfile(self.ipa_path):
            raise ValueError("Invalid IPA archive")

    def insepct(Self):
        with zipfile.ZipFile(self.ipa_path) as archive:

            files = archive.namelist()

            apps = [
                f for f in files
                if f.endswith(".app/Info.plist")
            ]

            if not apps:
                raise ValueError("No iOS application found")

            info_path = apps[0]

            with archive.open(info_path) as file:
                info = plistlib.load(file)
            
            executable = info.get(
                "CFBundleExecutable", "Unknown"
            )

            print("\n=== IPA2Linux Analyzer ===")
            print("Application:", info.get(
                "CFBundleDisplayName",
                info.get("CFBundleName", "Unknown")
            ))
            print("Bundle ID:", info.get(
                "CFBundleIdentifier", "Unknown"
            ))
            print("Version:", info.get(
                "CFBundleVersionString", "Unknown"
            ))
            print("Executable:", executable)
            print("Minimum iOS:", info.get(
                "MinimumOSVersion", "Unknown"
            ))

            executable_path = (
                str(Path(info_path).parent / executable)
            )

            if executable_path in files:
                binary = archive.read(executable_path)
                self.inspect_binary(binary)

            print("\nFiles:", len(files))

            return info

    def inspect_binary(self, binary):

        magic = binary[:4]

        formats = {
            b"\xcf\xfa\xed\xfe": "Mach-O 64-bit",
            b"\xfe\xed\xfa\xcf": "Mach-O 64-bit",
            b"\xca\xfe\xba\xbe": "Universal Mach-O",
            b"\xbe\xba\xfe\xca": "Universal Mach-O",
        }

        print("Binary format:",
        formats.get(magic, "Unknown format"))

        if len(binary) >= 8:
            little = struck.unpack("<I", magic)[0]
            print("Magic:", hex(little))

    def extract(self, destination="output/extracted"):

        destination = Path(destination)
        destination.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(self.ipa_path) as archive:
            
            for item in archive.infolist():

                path = Path(item.filename)

                if path.is_absolute() or ".." in path.parts:
                    continue

                archive.extract(item, destination)

        print("Extraction complete:", destination)

    def main():
        parser = argparse.ArgumentParser(
            description="IPA2Linux compatibility analyzer"
        )

        parser.add_argument("ipa", help="Input IPA file")

        parser.add_argument(
            "--extract",
            action="store_true",
            help="Extract IPA contents"
        )

        args = parser.parse_args()

        analyzer = IPAAnalyzer(args.ipa)

        analyzer = IPAAnalyzer(args.ipa)

        if args.extract:
            analyzer.extract()

    if __name__ == "__main__":
        main()