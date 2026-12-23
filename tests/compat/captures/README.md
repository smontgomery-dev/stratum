# Captures from real devices

`test_device_replay.py` runs the parsers against every `.json` file in this folder.
Nothing is here yet: the folder fills with captures from **Administration › Device
testing** (see [docs/device-testing.md](../../../docs/device-testing.md)).

To add one:

1. Test the device, then choose **Download capture**.
2. Read the file. Private data was replaced automatically, but this repository is
   public, so check it yourself: names, addresses, serial numbers, descriptions.
3. Run `python device_replay.py <file>`. If a parser was wrong, fix it and run it again.
4. When the result is right, run it with `--accept` and commit the file here.
