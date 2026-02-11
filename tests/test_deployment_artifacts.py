from pathlib import Path


def test_deployment_files_exist():
    required = [
        Path("Dockerfile"),
        Path("requirements.txt"),
        Path("cloudbuild.yaml"),
        Path("deploy/cloudrun-service.yaml"),
        Path("api/main.py"),
    ]
    for file in required:
        assert file.exists(), f"Missing deployment artifact: {file}"


def test_dockerfile_starts_api_on_cloud_run_port():
    dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
    assert "api.main:app" in dockerfile
    assert "--port" in dockerfile
    assert "8080" in dockerfile


def test_cloudbuild_deploys_cloud_run():
    cloudbuild = Path("cloudbuild.yaml").read_text(encoding="utf-8")
    assert "run" in cloudbuild
    assert "deploy" in cloudbuild
    assert "--port=8080" in cloudbuild
