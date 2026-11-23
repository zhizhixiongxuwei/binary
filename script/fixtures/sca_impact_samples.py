"""Build static-analysis fixtures from pinned Maven binaries without running sample code."""
import hashlib
import json
from pathlib import Path
import subprocess
from urllib.request import urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "test-fixtures/sca/impact-comparison"
ARTIFACTS = {
    ("commons-fileupload/commons-fileupload", "1.4"): "a4ec02336f49253ea50405698b79232b8c5cbf02cb60df3a674d77a749a1def7",
    ("commons-fileupload/commons-fileupload", "1.6.0"): "9383272c93569afeabedb16923a94a6dc8a5bd7a2f9f83bf326af4ee68434629",
    ("org/apache/commons/commons-compress", "1.25.0"): "d0ec8014ebbb0749f471803122b21796afddf2e98e194e4374622e5fbaf69f49",
    ("org/apache/commons/commons-compress", "1.26.0"): "051aceb8bbcc62d0f5b2b8ac72c53767f9c59bfbd050151e65bef6f51c8ed9c9",
    ("org/apache/poi/poi-ooxml", "5.3.0"): "9aff00ff55aea842c67d7b042b81a0aa99e9f5e1395d9947ca7cf1bcb74e5cb1",
    ("org/apache/poi/poi-ooxml", "5.4.0"): "98693442ed7d44791de4a57962b6c820ae678e0eba9cf854681b62ff62c9611d",
}
SOURCES = {
    "Upload": """var reader = new org.apache.commons.fileupload.FileUpload();
        reader.getItemIterator((org.apache.commons.fileupload.RequestContext) null);""",
    "Archive": """var input = new java.io.ByteArrayInputStream(new byte[0]);
        new org.apache.commons.compress.archivers.dump.DumpArchiveInputStream(input);""",
    "Document": """var input = new java.io.ByteArrayInputStream(new byte[0]);
        org.apache.poi.openxml4j.opc.OPCPackage.open(input);""",
    "Unused": "",
}
CASES = (
    ("fileupload", "commons-fileupload-1.4.jar", "commons-fileupload-1.6.0.jar", "Upload", "war"),
    ("compress", "commons-compress-1.25.0.jar", "commons-compress-1.26.0.jar", "Archive", "plain"),
    ("poi", "poi-ooxml-5.3.0.jar", "poi-ooxml-5.4.0.jar", "Document", "boot"),
)
LAYOUTS = {"war": "WEB-INF/", "plain": "", "boot": "BOOT-INF/"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_entry(archive, name, data):
    entry = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
    entry.compress_type = zipfile.ZIP_DEFLATED
    archive.writestr(entry, data)


def main():
    libs = OUT / "libs"
    source = OUT / "src"
    libs.mkdir(parents=True, exist_ok=True)
    source.mkdir(exist_ok=True)
    for (module, version), expected in ARTIFACTS.items():
        filename = f"{module.rsplit('/', 1)[-1]}-{version}.jar"
        destination = libs / filename
        if not destination.exists():
            with urlopen(f"https://repo.maven.apache.org/maven2/{module}/{version}/{filename}", timeout=60) as response:
                binary = response.read()
            if hashlib.sha256(binary).hexdigest() != expected:
                raise ValueError(f"Unexpected artifact digest for {filename}")
            destination.write_bytes(binary)
        if digest(destination) != expected:
            raise ValueError(f"Unexpected artifact digest for {filename}")

    for name, body in SOURCES.items():
        (source / f"{name}.java").write_text(
            f"public class {name} {{ public static void main(String[] args) throws Exception {{ {body} }} }}\n",
            encoding="utf-8",
        )
    subprocess.run([
        "docker", "run", "--rm", "--network", "none", "-v", f"{ROOT}:/src",
        "-w", "/src/test-fixtures/sca/impact-comparison", "maven:3.9.11-eclipse-temurin-21",
        "javac", "--release", "11", "-cp",
        ":".join(f"libs/{affected}" for _, affected, _, _, _ in CASES),
        "-d", "classes", *[f"src/{name}.java" for name in SOURCES],
    ], check=True)
    manifest = {}
    for name, affected, fixed, caller, layout in CASES:
        prefix = LAYOUTS[layout]
        extension = "war" if layout == "war" else "jar"
        for variant, dependencies, main_class in (
            ("positive", affected, caller), ("unused", affected, "Unused"), ("fixed", fixed, caller),
        ):
            target = OUT / f"{name}-{variant}.{extension}"
            with zipfile.ZipFile(target, "w") as archive:
                write_entry(archive, (prefix + "classes/" if prefix else "") + main_class + ".class",
                            (OUT / "classes" / f"{main_class}.class").read_bytes())
                write_entry(archive, prefix + "lib/" + dependencies, (libs / dependencies).read_bytes())
                write_entry(archive, "META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n\n")
            manifest[target.name] = digest(target)
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
