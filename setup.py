from setuptools import find_packages, setup

setup(
    name="harmony-device-kit",
    version="0.1.0",
    description="Fuzzing-agnostic HarmonyOS device adaptation layer for KVM emulators and real devices",
    packages=find_packages(include=["harmony_device_kit*"]),
    python_requires=">=3.10",
)
