from setuptools import setup, find_packages

setup(
    name="protego-cps",
    version="0.1.0",
    packages=find_packages(),
    install_requires=[
        "pandas>=1.5.3,<2.0.0",
        "numpy>=1.24.0,<2.0.0",
        "scikit-learn>=1.3.0,<2.0.0",
        "aiokafka>=0.8.0,<1.0.0",
        "psycopg2-binary>=2.9.0,<3.0.0",
        "joblib>=1.3.0,<2.0.0",
    ],
    python_requires=">=3.8",
) 