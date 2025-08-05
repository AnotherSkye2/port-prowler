<p style="text-align: center; font-size: 36px">🕷️</p>
<h1 style="text-align: center">Port Prowler</h1>
<p style="text-align: center"></p>

### Project Overview
The project is the third one in the Cybersecurity module I am studying at kood/Jõhvi.  
This time I created a CLI tool that allows the user to scan the ports of a server. 

## Built with:
[![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=fff)](#)
## Features
* A CLI interface, complete with a thorough help message
* Port scanning, of which there are 3 scans: TCP, UDP and SYN
* Saves the output to a file



## Setup
### Prerequisites:
- [pipenv](https://pipenv.pypa.io/en/latest/) - ```pip install pipenv```
### Installation
1. Clone the repository:  

        https://gitea.kood.tech/skyehakomaa/invisibits

2. Navigate to the `invisibits` directory  

3. Run `pipenv install` to install all necessary packages

4. Run `pipenv shell` to activate local virtual environment

**And you're all good to go!**
## Usage
To use the application, run `sudo -E env "PATH=$PATH" pipenv run python3 port-prowler.py <ip>`, where `<ip>` is the ip address you wish to scan. (You can also find this command in `command.txt`) The default ports are the top 1000 ports that Nmap uses (https://nmap.org/book/performance-port-selection.html) and the default scan is a SYN scan. To find the rest of the settings, run `pipenv run python3 port-prowler.py -h`
