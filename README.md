该IDA插件通过预训练的机器学习模型，帮助您在不同版本的x64二进制可执行文件中快速定位相同函数。

完全基于CPU运行，仅在IDA 9.3/Python 3.11环境下进行测试，后续短期内无更新维护计划（看缘分）。

在4w个函数的文件上分析峰值占用1100MB内存，6% CPU。

安装教程：把文件放到IDA/plugins目录。
需要在IDA环境对应的python中安装以下依赖库：
python -m pip install numpy onnxruntime

使用场景：旧版本已分析过的文件A，新版本待分析的文件B。
需要从文件B中定位已经分析过的文件A中的对应函数。

在文件A中任意函数体，查看DeepFuncSimilar->导出至剪辑版

<img width="945" height="669" alt="image" src="https://github.com/user-attachments/assets/600ef937-ac25-44fe-ab1e-d176d030ec89" />

在文件B的Edit->Plugins->DeepFuncSimilar->匹配->由剪辑版匹配

<img width="481" height="536" alt="image" src="https://github.com/user-attachments/assets/8ce41fd5-ae1e-45db-a4f9-062fa57b8d6a" />

设置显示的最相似函数数量，建议5，开始匹配，等待结果

<img width="424" height="249" alt="image" src="https://github.com/user-attachments/assets/394bd247-94ee-4630-ac8b-0fd89cf8adb9" />

结果页面如下：

<img width="892" height="181" alt="image" src="https://github.com/user-attachments/assets/4eec9d5f-3871-4b74-a525-3c82512cb5bf" />

该模型使用了共1098个样本（包括训练集、验证集）进行训练，不代表该技术方向的最终效果！
