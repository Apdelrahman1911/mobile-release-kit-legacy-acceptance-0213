"""Exercise the original signed packages on a fresh private GitHub Actions host."""

import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import zipfile

REPOSITORY = "Apdelrahman1911/mobile-release-kit"
SOURCE = "4e821384cd912562dd5e30b195e87c113bd2d09f"
TREE = "50393070e54b402a5ac1bac63e411fa1fbd1ad14"
BUILD = "45904194634"
CARRIER = "45913358576"
ARCHIVE = "15162420908"
ARCHIVE_SHA256 = "0fdf2393962fcdd6b8fa5a589a000cb5b6e9a701d6217a083f96e845f630f3d9"
PREDECESSOR = dict(sourceCommit="ac506bb3aa663b1389f21d2cc2ff4b9b21ad96e3",
                   release="macos26-arm64-desktop-04", packageVersion="0.1.4",
                   packageSha256="ed44a41a0b286ce831fe18c36e5178afbab492ce12e77aff294ce3dfaa0a4f15")
SIDECARS = {
    "producer.json": "44d7145cbc53faf60e41be2f522f401c35c608a8dfabfdf8fbfde94a8829d41c",
    "producer.sig": "52ae4d2de9141118907605b64a65d3464ab62cd0e1ba9de1e3e73c0a65662810",
}
WORK = Path(os.environ["MRK_REPLAY_WORK"])
EVIDENCE = WORK / "evidence"
MEDIA = WORK / "media"
INPUTS = Path(os.environ["GITHUB_WORKSPACE"])
update = runpy.run_path("desktop/tools/macos_update_check.py")
release = runpy.run_path("desktop/tools/macos_release_media.py")
need = update["need"]
digest = update["digest"]


def write_json(name, content):
    path = EVIDENCE / name
    pending = path.with_suffix(".next")
    pending.write_text(json.dumps(content, indent=2, sort_keys=True) + "\n")
    pending.replace(path)


def run(*argv, **options):
    return subprocess.run(argv, capture_output=True, check=True, timeout=180, **options).stdout


def acquire():
    record = {"sourceCommit": SOURCE, "sourceTree": TREE, "buildRun": BUILD,
              "carrierRun": CARRIER, "frozenArtifact": ARCHIVE, "stage": "artifact-download"}
    try:
        archive = WORK / "frozen.zip"
        parts = sorted((INPUTS / "candidate-frozen-copy").glob("frozen.zip.part-*"))
        if parts:
            need([part.name for part in parts] == ["frozen.zip.part-aa", "frozen.zip.part-ab"],
                 "staged-frozen-copy-roster")
            join_parts(parts, archive)
        else:
            with archive.open("xb") as output:
                response = subprocess.run(["gh", "api", f"repos/{REPOSITORY}/actions/artifacts/{ARCHIVE}/zip"],
                                          stdout=output, stderr=subprocess.PIPE, timeout=180)
            if response.returncode:
                status = re.search(rb"\(HTTP ([0-9]{3})\)", response.stderr)
                record["downloadStatus"] = status.group(1).decode("ascii") if status else "unavailable"
            need(response.returncode == 0, "frozen-archive-download")
        need(digest(archive) == ARCHIVE_SHA256, "frozen-archive-sha256")
        names = (*release["image_names"]("0.2.13"), "RELEASE-MANIFEST.json", "SHA256SUMS")
        with zipfile.ZipFile(archive) as zipped:
            need(len(zipped.namelist()) == len(names) and set(zipped.namelist()) == set(names),
                 "frozen-archive-roster")
            zipped.extractall(MEDIA, members=names)
        record["stage"] = "frozen-package-and-attestation-admission"
        manifest = release["verify_frozen"](MEDIA, SOURCE, TREE, BUILD, CARRIER)
        for name in names:
            run("gh", "attestation", "verify", str(MEDIA / name), "--repo", REPOSITORY, "--source-ref", "refs/heads/main",
                "--source-digest", SOURCE, "--deny-self-hosted-runners", "--signer-workflow", release["SIGNER_WORKFLOW"])
        install = release["inspect_image"](MEDIA / names[0], "Install")
        remove = release["inspect_image"](MEDIA / names[1], "Remove")
        release["package_identities"](install, remove, source=SOURCE, release=manifest["release"], version=manifest["version"])
        need(manifest["packages"] == {"Install.pkg": install[1], "Remove.pkg": remove[1]},
             "frozen-native-package-records")
        record.update(stage="frozen-assets-verified", manifestSha256=digest(MEDIA / "RELEASE-MANIFEST.json"),
                      installSha256=manifest["packages"]["Install.pkg"]["sha256"],
                      removeSha256=manifest["packages"]["Remove.pkg"]["sha256"])
    except (OSError, ValueError, subprocess.SubprocessError, update["Failed"]) as error:
        record["failureCategory"] = type(error).__name__
        print("Private verification stopped at " + record["stage"], flush=True)
        raise
    finally:
        write_json("FROZEN.json", record)


def join_parts(parts, target):
    with target.open("xb") as output:
        for part in parts:
            need(part.is_file() and not part.is_symlink() and 0 < part.stat().st_size <= 64 * 1024**2, "input-part")
            with part.open("rb") as source:
                shutil.copyfileobj(source, output)


def predecessor():
    fixture = INPUTS / "legacy-fixture"
    folder = WORK / "previous"
    sidecars = folder / "producer-root"
    sidecars.mkdir(parents=True, mode=0o700)
    package = folder / "Install.pkg"
    parts = [fixture / ("Install.pkg.part-" + suffix) for suffix in ("aa", "ab")]
    need(sorted(path.name for path in fixture.iterdir()) == sorted([part.name for part in parts] + list(SIDECARS)),
         "predecessor-fixture-roster")
    join_parts(parts, package)
    need(digest(package) == PREDECESSOR["packageSha256"], "predecessor-package-sha256")
    for name, expected in SIDECARS.items():
        shutil.copyfile(fixture / name, sidecars / name)
        need(digest(sidecars / name) == expected, "predecessor-sidecar-sha256")
    producer = json.loads((sidecars / "producer.json").read_bytes())["releaseSet"]["current"]
    need(all(producer[key] == value for key, value in PREDECESSOR.items()), "predecessor-signed-descriptor-identity")
    key = WORK / "producer-key.pem"
    key.write_bytes(run("/usr/bin/openssl", "x509", "-inform", "der", "-in", str(release["CERT"]), "-pubkey", "-noout"))
    payload = b"MobileReleaseKit-package-producer-v2\0" + (sidecars / "producer.json").read_bytes()
    run("/usr/bin/openssl", "dgst", "-sha256", "-verify", str(key),
        "-signature", str(sidecars / "producer.sig"), input=payload)
    return folder


def candidate(manifest):
    folder = WORK / "next"
    sidecars = folder / "producer-root"
    sidecars.mkdir(parents=True, mode=0o700)
    image = MEDIA / release["image_names"](manifest["version"])[0]
    with release["mount_readonly"](image, WORK) as volume:
        shutil.copyfile(volume / "Install.pkg", folder / "Install.pkg")
        for name in SIDECARS:
            shutil.copyfile(volume / name, sidecars / name)
    need(digest(folder / "Install.pkg") == manifest["packages"]["Install.pkg"]["sha256"], "candidate-package-sha256")
    return folder


def run_upgrade():
    result = {"passed": False, "mode": "direct-0.1.4-to-0.2.13", "predecessor": PREDECESSOR}
    steps = []
    stage = "fixture-admission"
    try:
        need(not update["STATE"].exists() and not update["USER_DATA"].exists() and
             not Path("/Applications/Mobile Release Kit.app").exists(), "runner-not-fresh")
        manifest = json.loads((MEDIA / "RELEASE-MANIFEST.json").read_bytes())
        frozen = json.loads((EVIDENCE / "FROZEN.json").read_bytes())
        need(frozen["stage"] == "frozen-assets-verified" and
             frozen["manifestSha256"] == digest(MEDIA / "RELEASE-MANIFEST.json"), "frozen-provenance")
        result["frozenRelease"] = frozen
        result["hostOS"] = run("/usr/bin/sw_vers", "-productVersion").decode().strip()
        result["hostArchitecture"] = run("/usr/bin/uname", "-m").decode().strip()
        need(result["hostOS"].startswith("26.") and result["hostArchitecture"] == "arm64", "desktop26-arm64")
        previous = predecessor()
        result["predecessorPackageTrust"] = update["package_acceptance"](previous / "Install.pkg")
        current = candidate(manifest)
        os.environ["MRK_FROZEN_RELEASE_MEDIA"] = str(MEDIA)

        stage = "original-installed-identity"
        result["originalInstallReturn"] = update["install"]("previous", previous, steps, evidence=EVIDENCE)
        need(result["originalInstallReturn"] == 0, "original-native-installer")
        old = result["originalInstalled"] = update["installed_state"]()
        need(all(old[key] == value for key, value in PREDECESSOR.items()) and old["bundleShortVersion"] == "0.1.4",
             "original-receipt-identity")
        old_app = update["APP"].lstat()
        seeded = update["seed_user_data"]()
        credential = update["seed_update_credential"]()
        result["seededFiles"] = sorted(seeded)

        stage = "candidate-installed-identity"
        result["updateReturn"] = update["install"]("next", current, steps, evidence=EVIDENCE)
        need(result["updateReturn"] == 0, "candidate-native-installer")
        installed = result["afterUpdate"] = update["installed_state"]()
        need((installed["sourceCommit"], installed["release"], installed["packageVersion"],
              installed["bundleShortVersion"], installed["packageSha256"], installed["cliReturn"]) ==
             (SOURCE, manifest["release"], "0.2.13", "0.2.13", frozen["installSha256"], 0),
             "candidate-receipt-identity")
        result["dataPreserved"] = update["manifest"]() == seeded
        result["credentialPreserved"] = update["update_credential_matches"](credential)
        need(result["dataPreserved"] and result["credentialPreserved"], "upgrade-data-preservation")
        state = json.loads(run("/usr/bin/sudo", "-n", "/bin/cat", str(update["STATE"] / "installation-v2.json")))
        retained = [row for row in state["retained"]
                    if all(row["release"][key] == value for key, value in PREDECESSOR.items())]
        need(len(retained) == 1 and update["hex_field"](retained[0]["app"]["invocation"], 32),
             "original-retained-bundle-receipt")
        retained_path = update["STATE"] / (".retained-app-" + retained[0]["app"]["invocation"])
        result["originalRetainedBundle"] = os.path.samestat(old_app, retained_path.lstat())
        need(result["originalRetainedBundle"], "original-retained-bundle-identity")

        stage = "downgrade-refusal"
        result["downgradeReturn"] = update["install"]("downgrade", previous, steps, expect_success=False)
        need(result["downgradeReturn"] != 0 and update["installed_state"]() == installed, "downgrade-refusal")
        need(update["manifest"]() == seeded and update["update_credential_matches"](credential),
             "downgrade-fixture-preservation")
        stage = "candidate-first-launch"
        launch = result["firstLaunch"] = update["launch_smoke"](
            "after-direct-legacy-upgrade", WORK, EVIDENCE, steps, observe=update["first_launch_observe"])
        update["require_runtime"](launch, "after-direct-legacy-upgrade-runtime")
        data = update["manifest"]()
        result["dataPreservedAfterLaunch"] = all(data.get(key) == value for key, value in seeded.items())
        result["credentialPreservedAfterLaunch"] = update["update_credential_matches"](credential)
        need(result["dataPreservedAfterLaunch"] and result["credentialPreservedAfterLaunch"], "launch-fixture-preservation")
        stage = "verified"
        result["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, update["Failed"]) as error:
        result["failure"] = str(error)[:200]
    finally:
        result.update(stage=stage, steps=steps)
        write_json("RESULT.json", result)
        try:
            update["install_log_excerpt"](EVIDENCE)
        except (OSError, subprocess.SubprocessError):
            print("The native log excerpt was unavailable.", flush=True)
        print(json.dumps({key: result.get(key) for key in ("stage", "passed", "failure", "updateReturn",
                                                          "dataPreserved", "credentialPreserved")}), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    if sys.argv == [sys.argv[0], "acquire"]:
        acquire()
    elif sys.argv == [sys.argv[0], "test"]:
        raise SystemExit(run_upgrade())
    else:
        raise SystemExit("Expected acquire or test")
