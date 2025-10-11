from setuptools import setup, find_packages

setup(
    name="protego-cps",
    version="0.1.0",
    packages=find_packages(),
    install_requires=[
        "pandas==1.5.3",
        "numpy==1.24.2",
        "scikit-learn==1.5.0",
        "aiokafka==0.8.0",
        "psycopg2-binary==2.9.6",
        "joblib==1.3.0",
    ],
    python_requires=">=3.8",
) 