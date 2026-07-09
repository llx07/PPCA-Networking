docker build -f testbed/Dockerfile.ping-netns -t network-toolkit-ping-netns .
docker run --rm --privileged network-toolkit-ping-netns
