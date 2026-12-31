# First steps

On this page you install Cloud Disk Explorer, open a disk image, and copy files out of it. You use the command line
first, and then the graphical interface. A cloud account is not necessary: the practice image is in the repository.

Python 3.11 to 3.14 and Git are necessary. To get them, read the page for your system:
[Mac](install-mac.md), [Linux](install-linux.md) or [Windows](install-windows.md). If you did all the steps there, continue
with step 2 on this page.

## 1. Install Cloud Disk Explorer

Install Cloud Disk Explorer from a copy of its repository. It is not on PyPI.

On macOS and Linux, type these commands:

```sh
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git && cd CloudDiskExplorer
python3 -m venv .venv
.venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps -e .
. .venv/bin/activate
```

On Windows, type these commands in PowerShell:

```powershell
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git
cd CloudDiskExplorer
python -m venv .venv
.venv\Scripts\pip install --only-binary :all: --require-hashes -r requirements.lock
.venv\Scripts\pip install --no-deps -e .
Set-Alias cdexp "$PWD\.venv\Scripts\cdexp.exe"
```

The last command lets you type `cdexp` in this terminal. If you open a new terminal, go to the `CloudDiskExplorer`
folder and type the last command again.

Then examine the installation:

```sh
cdexp doctor
```

This command shows the Python build, the libraries and the other programs that Cloud Disk Explorer can use. The word
`MISSING` is not an error. The line below it tells you what you cannot do without that part. For this page, the parts
that are `MISSING` below `extras` or `programs` are not necessary.

## 2. Open the practice image

The practice image is a copy of a floppy disk. It is an EnCase image in two files. Give the image a short name, and
then show its contents:

```sh
cdexp add practice tests/fixtures/ewf/encase6-split.E01
cdexp info practice
```

The `add` command saves the name. The `info` command opens the image. The last lines that it shows are the volumes:

```
volumes:
  [0]     1.4M fat    whole disk @0
```

The number in brackets is the volume label. This image has one volume, but many disks have more than one.

**If you do not select a volume, a command reads the largest volume that has a known file system.** That volume is
possibly not the one that you want. To select a volume, add `-v` and the volume label to the command, for example
`-v 0`.

## 3. Look at the files

```sh
cdexp ls practice / -l
cdexp tree practice /
cdexp find practice "*.txt"
cdexp cat practice /README.TXT
```

Before Cloud Disk Explorer can show the files, it makes an index of the volume. It makes this index one time for each
volume. For a large disk, or a disk in the cloud, this step is longer.

Remember these three points when you read the results:

- **Deleted files:** `ls` and `find` show an `x` at the start of the line. `tree` shows `(deleted)`. In the results of
  `find`, the number after `@` identifies the deleted file.
- **Times:** a time that ends with `Z` is in Coordinated Universal Time (UTC). A time without `Z` is a local time. The
  File Allocation Table (FAT) file system of this image does not record a time zone. Thus, Cloud Disk Explorer shows the
  time that is on the disk and does not calculate UTC.
- **Quotation marks:** put a name that contains `*`, or that starts with `@`, in quotation marks. If you do not, the
  terminal can change the name.

## 4. Copy files to your computer

```sh
cdexp cp practice /DOCS -r -o ./practice-out
cdexp cp practice "@10144" --deleted -o ./practice-out
```

The command with `/DOCS` copies a folder. The command with `"@10144"` copies a deleted file, which its number
identifies.

The files are in the `practice-out` folder. The same folder contains the manifest, `cdexp-manifest.csv`. The manifest
has one line for each file. The line includes this data:

- The path of the file in the image
- The times of the file
- The MD5, SHA-1 and SHA-256 hashes.

**For a deleted file, always read the `notes` column of the manifest.** Other files can use the space of a deleted file.
Thus, the copy is possibly not the same as the initial file. In this example, the note tells you that most of the space
contains only zeros.

## 5. Compare the image with its hashes

An EnCase image contains the hashes from the time when a person made the image. This command reads the full image,
calculates the hashes again, and compares them:

```sh
cdexp check-image practice
```

If the last lines include `verified: True`, the contents of the image agree with the hashes in the image. This result
has two limits:

- A person who changes an image can also change the hashes in it. Thus, compare the hashes with the written record of the
  person who made the image.
- The result does not tell you what occurred on the disk before that time.

## 6. Use the graphical interface

```sh
cdexp gui
```

This command starts a server on your computer and opens your browser. Other computers cannot connect to this server. To
stop the server, push Ctrl+C in the terminal.

Copy a file with the graphical interface:

1. In the **Explorer** pane on the left, open **Local images**.
2. Click **practice**. The command line and the graphical interface use the same list of disks.
3. Adjacent to volume 0, click **Open**.
4. Click a file. The **Properties** pane on the right shows the data about that file.
5. Click **Export**.
6. In **Output folder on this computer**, type the path of a folder.
7. In the dialog, click **Export**.

The folder contains the file and a manifest, as with the `cdexp cp` command.

To open a different disk, click **Add disk**.

## 7. Remove the name

```sh
cdexp remove practice
```

This command removes the name `practice` from the list of disks. It does not change the image. The index stays in the
cache.

## More information

- **To open a disk in the cloud,** read about [Azure](cli.md#azure-open), [AWS](cli.md#aws-open) or
  [Google Cloud](cli.md#gcp-open). These commands can make a snapshot or a virtual machine in your cloud account. You
  pay for it until you delete it.
- **To open an encrypted disk,** read about the [`unlock` command](cli.md#unlock).
- **To see a full investigation,** read the [walkthrough](cli.md#walkthrough-an-end-to-end-investigation).
- **Before you use the results as evidence,** read [Evidence handling](../forensics/evidence-handling.md).
- **For all other information,** read the guides to the [graphical interface](gui.md) and the [command line](cli.md).
