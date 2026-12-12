from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="scopeforge",
    version="1.0.0",
    author="MadameSir3n",
    author_email="your-email@example.com",
    description="Advanced scope lifecycle management, validation, and legal parsing for bug bounty programs",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/MadameSir3n/scopeforge",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Software Development :: Libraries",
        "Topic :: Utilities",
    ],
    python_requires=">=3.8",
    install_requires=[
        "requests>=2.25.0",
        "python-dateutil>=2.8.0",
        "urllib3>=1.26.0",
        "PyYAML>=6.0",
        "dnspython>=2.0.0",
        "python-whois>=0.8.0",
    ],
    extras_require={
        "dev": [
            "pytest>=6.0.0",
            "pytest-cov>=2.0.0",
            "black>=20.0.0",
            "flake8>=3.8.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "scopeforge=scopeforge.cli:main",
        ],
    },
)