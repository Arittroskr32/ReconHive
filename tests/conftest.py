import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
_tmp = tempfile.mkdtemp(prefix="reconhive-test-")
os.environ["RECONHIVE_PROJECTS_DIR"] = _tmp
os.environ["RECONHIVE_TESTING"] = "1"
os.environ["RECONHIVE_TOKEN"] = "testtoken"
os.environ["PATH"] = str(HERE / "fake_bin") + os.pathsep + os.environ["PATH"]
sys.path.insert(0, str(HERE.parent))
