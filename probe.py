import os, sys, logging
from mvt.common import config, indicators
i = indicators.Indicators(logging.getLogger("x"))
i.load_indicators_files([])
d = indicators.MVT_INDICATORS_FOLDER
print("RESULT", sys.argv[1], "| data folder:", indicators.MVT_DATA_FOLDER.replace(os.path.expanduser("~"), "~"),
      "| files:", len(os.listdir(d)) if os.path.isdir(d) else 0, "| indicators loaded:", i.total_ioc_count)
