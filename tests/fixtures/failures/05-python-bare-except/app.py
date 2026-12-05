def load(path):
    try:
        with open(path, "r") as handle:
            return handle.read()
    except:
        pass
