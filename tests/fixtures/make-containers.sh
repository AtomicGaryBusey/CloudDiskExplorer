#!/bin/bash
# Containers that Docker, Podman and containerd made themselves, on ext4 volumes copied while they ran, and what each engine said of
# them then. No image is downloaded: the one there is, is made here from one small program.
#   sudo ./make-containers.sh OUT [classic|containerd ...]
#     classic: Docker with its own store (overlay2), and Podman. containerd: Docker with containerd's store, and containerd itself
# Made on an Ubuntu 24.04 VM with its packages docker.io, docker-buildx, podman and containerd. It takes the machine's engines over
# while it runs (their folders are mounted over, nothing in them is touched): not for a machine with containers of its own.
set -euo pipefail
out=$(realpath "$1"); shift
work=$(mktemp -d); here=$work/build; mkdir "$here"
cat > "$here/app.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int n, char **a) {
    if (n > 2 && !strcmp(a[1], "say")) { puts(a[2]); fprintf(stderr, "and on stderr\n"); }
    if (n > 2 && !strcmp(a[1], "exit")) return atoi(a[2]);
    if (n > 2 && !strcmp(a[1], "write")) { FILE *f = fopen(a[2], "w"); if (!f) return 9; fputs("written in the container\n", f); fclose(f); }
    if (n > 1 && !strcmp(a[1], "wait")) { puts("waiting"); fflush(stdout); for (;;) pause(); }
    return 0;
}
C
gcc -static -Os -s -o "$here/app" "$here/app.c"
echo "a setting" > "$here/app.conf"
cat > "$here/Dockerfile" <<'D'
FROM scratch
COPY app /app
COPY app.conf /etc/app.conf
ENV APP_MODE=test APP_EMPTY=
LABEL org.example.title=app
EXPOSE 8080/tcp
VOLUME /data
ENTRYPOINT ["/app"]
CMD ["say", "hello"]
D
dirs="var/lib/docker var/lib/containers var/lib/containerd etc/docker etc/containers etc/containerd srv/share"
services="docker.socket docker.service containerd.service"

begin() {               # a volume, its folders mounted over the engines' own
    systemctl stop $services 2>/dev/null || true
    truncate -s 96M "$work/$1.img"
    mke2fs -q -t ext4 -m 0 -J size=4 -N 6000 -L "$1" "$work/$1.img"
    mkdir -p "$work/top"; mount -o loop "$work/$1.img" "$work/top"
    for d in $dirs; do mkdir -p "$work/top/$d" "/$d"; done
    cp -a /etc/containers/. "$work/top/etc/containers/" 2>/dev/null || true
    for d in $dirs; do mount --bind "$work/top/$d" "/$d"; done
    mkdir -p "$work/top/root/.docker"
    printf 'root:x:0:0:root:/root:/bin/bash\n' > "$work/top/etc/passwd"
    printf '{"auths": {"registry.example.org": {"auth": "bm90OmEgcmVhbCBvbmU="}, "other.example.org": {}}}' > "$work/top/root/.docker/config.json"
}

copy() {                # as if the power were cut now: the engines and their containers still run
    sync; fsfreeze -f "$work/top"
    cp --sparse=always "$work/$1.img" "$work/copy.img"
    fsfreeze -u "$work/top"
    xz -9e -T0 -c "$work/copy.img" > "$out/containers-$1.img.xz"
}

finish() {
    docker ps -aq | xargs -r docker rm -f >/dev/null 2>&1 || true
    podman rm -af >/dev/null 2>&1 || true; podman pod rm -af >/dev/null 2>&1 || true
    ctr -n work task kill -s KILL byhand >/dev/null 2>&1 || true
    systemctl stop $services 2>/dev/null || true
    sleep 1
    findmnt -rno TARGET | grep -E '^/(var/lib/(docker|containers|containerd)|run/(containers|docker|containerd)/)' | sort -r | xargs -r -n1 umount -l 2>/dev/null || true
    for d in $dirs; do umount -l "/$d" 2>/dev/null || true; done
    umount -l "$work/top" 2>/dev/null || true
}
trap 'finish; rm -r "$work"' EXIT

docker_cases() {        # the same containers for both of Docker's stores
    docker build -q -t example/app:1 "$here" >/dev/null
    docker tag example/app:1 example/app:latest
    docker network create appnet >/dev/null
    docker volume create --label use=data appdata >/dev/null
    docker volume create unused >/dev/null
    docker run -d --name web -p 127.0.0.1:8081:8080 -p 9000-9001:9000-9001/udp -v appdata:/data -v /srv/share:/mnt/share:ro \
        -e DB_PASSWORD=not-a-real-one -e EMPTY= --label tier=front --label api_token=not-a-real-one --restart unless-stopped \
        --cap-add NET_ADMIN --network appnet example/app:1 wait >/dev/null
    docker run --name failed example/app:1 exit 3 || true
    docker run --name writer example/app:1 write /etc/added.txt
    docker create --name never example/app:1 say never >/dev/null
    docker run -d --name powerful --privileged --pid host --network host -v /:/host -v /var/run/docker.sock:/var/run/docker.sock \
        example/app:1 wait >/dev/null
    docker run -d --name held --restart on-failure:5 example/app:1 wait >/dev/null; docker pause held >/dev/null
    docker run --name local --log-driver local example/app:1 say "in the local log"
    docker run --name silent --log-driver none example/app:1 say nothing
    docker run --rm example/app:1 say "removed when it ended"
    docker run --name gone example/app:1 say gone; docker rm gone >/dev/null
    echo "another" > "$here/app.conf"; docker build -q -t example/app:1 "$here" >/dev/null       # app:1 is another image now
    docker ps -aq --no-trunc | xargs docker inspect > "$out/containers-$1-docker.json"
    docker image ls -aq --no-trunc | sort -u | xargs docker image inspect > "$out/containers-$1-images.json"
    docker volume ls -q | xargs docker volume inspect > "$out/containers-$1-volumes.json"
}

for which in "${@:-classic}"; do
    begin "$which"
    if [ "$which" = classic ]; then
        echo '{"storage-driver": "overlay2", "features": {"containerd-snapshotter": false}}' > /etc/docker/daemon.json
        systemctl start containerd docker
        docker_cases classic
        docker image save example/app:latest -o "$work/app.tar"
        podman load -q -i "$work/app.tar" >/dev/null
        podman volume create --label use=data poddata >/dev/null
        printf not-a-real-one | podman secret create apppass - >/dev/null
        app=$(podman images -q --no-trunc | head -1)
        podman run -d --name pweb -p 8085:8080 -v poddata:/data -v /srv/share:/mnt/share:ro -e DB_PASSWORD=not-a-real-one --secret apppass \
            --cap-add NET_ADMIN --label tier=front --restart always --log-driver k8s-file example/app wait >/dev/null
        podman run --name pfailed --log-driver k8s-file example/app exit 4 || true
        podman create --name pnever example/app say never >/dev/null
        podman run -d --name ppowerful --privileged --pid host --network host -v /:/host example/app wait >/dev/null
        podman pod create --name both --infra=false --label team=example >/dev/null
        podman run --pod both --name inpod example/app say "in a pod"
        podman ps -aq --no-trunc | xargs podman inspect > "$out/containers-$which-podman.json"
        podman pod inspect both > "$out/containers-$which-pods.json"
        # what nothing names: a layer, a container's folder and a volume, as a removal that was cut off leaves them
        mkdir -p /var/lib/docker/overlay2/$(printf 'f%.0s' {1..64})/diff "/var/lib/docker/containers/$(printf 'e%.0s' {1..64})" \
            /var/lib/docker/volumes/left/_data /var/lib/containers/storage/overlay/$(printf 'd%.0s' {1..64})/diff
        echo left > /var/lib/docker/volumes/left/_data/file
    else
        echo '{"features": {"containerd-snapshotter": true}}' > /etc/docker/daemon.json
        systemctl start containerd docker
        docker_cases containerd
        docker image save example/app:latest -o "$work/app.tar"
        ctr -n work image import "$work/app.tar" >/dev/null
        ctr -n work run -d --label owner=example --env DB_PASSWORD=not-a-real-one --privileged "$(ctr -n work image ls -q | head -1)" byhand /app wait
        ctr -n work container info byhand > "$out/containers-$which-ctr.json"
        mkdir -p /var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/999/fs
    fi
    docker version --format '{{.Server.Version}}' > "$out/containers-$which.versions"; podman --version >> "$out/containers-$which.versions"; containerd --version >> "$out/containers-$which.versions"
    python3 - "$out" "$which" <<'P'        # what the engines said, as one file
import json, lzma, os, sys
out, which = sys.argv[1:]
said = {}
for part in ("docker", "images", "volumes", "podman", "pods", "ctr"):
    path = f"{out}/containers-{which}-{part}.json"
    if os.path.exists(path):
        said[part] = json.load(open(path))
        os.unlink(path)
path = f"{out}/containers-{which}.versions"
said["versions"] = open(path).read().split("\n")[:3]
os.unlink(path)
open(f"{out}/containers-{which}.json.xz", "wb").write(lzma.compress(json.dumps(said, sort_keys=True).encode(), preset=9 | lzma.PRESET_EXTREME))
P
    copy "$which"; finish; echo "$which done"
done
