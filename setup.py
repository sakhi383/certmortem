from setuptools import setup, find_packages

setup(
    name="certmortem",
    version="0.2.0",
    description="Post-Breach Certificate & Secret Forensics",
    packages=find_packages(),
    python_requires=">=3.11",
    install_requires=[
        "requests>=2.31.0",
        "cryptography>=41.0.0",
        "dnspython>=2.4.0",
        "flask>=3.0.0",
        "flask-cors>=4.0.0",
    ],
    entry_points={
        "console_scripts": [
            "certmortem=certmortem.cli:main",
        ],
    },
)
