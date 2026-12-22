FROM eclipse-temurin:21-jdk
WORKDIR /app
COPY HMACStoryWeb.java .
RUN javac -encoding UTF-8 HMACStoryWeb.java
CMD ["java", "HMACStoryWeb"]
